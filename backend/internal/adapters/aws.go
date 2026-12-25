package adapters

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/charlesgibbons/taisclann/backend/internal/adapter"
)

// Amazon Web Services, read directly with signed requests: EC2 instances,
// RDS databases, Lambda functions, EKS clusters, S3 buckets and load
// balancers, in every region the account uses.

func init() { adapter.Register(awsAdapter{}) }

var awsServices = []string{"ec2", "rds", "lambda", "eks", "s3", "elb"}

type awsAdapter struct{}

func (awsAdapter) Manifest() adapter.Manifest {
	return adapter.Manifest{
		Name: "aws", Title: "Amazon Web Services", Category: "Cloud", Version: "1.0.0", Status: "core", Runs: "collector",
		Description: "EC2 instances, RDS databases, Lambda functions, EKS clusters, S3 buckets and load balancers across your regions, read directly from AWS's APIs. No Steampipe needed.",
		Types:       []string{"cloud_account", "server", "database", "application", "cluster", "network_device"},
		Fields: []adapter.Field{
			{Key: "credentials", Label: "Credentials", Type: "select", Options: []string{"Access key", "The collector's own (environment or instance role)"}, Default: "Access key", Group: "Connection"},
			{Key: "accessKeyId", Label: "Access key ID", Type: "text", Group: "Connection", Placeholder: "AKIA…", ShowIf: "credentials=Access key"},
			{Key: "secretAccessKey", Label: "Secret access key", Type: "secret", Group: "Connection", ShowIf: "credentials=Access key"},
			{Key: "roleArn", Label: "Role to assume (optional)", Type: "text", Group: "Connection", Placeholder: "arn:aws:iam::123456789012:role/taisclann-read",
				Help: "Read another account by assuming a role there with the credentials above"},
			{Key: "externalId", Label: "External ID", Type: "text", Group: "Connection", Help: "If the role's trust policy asks for one"},
			{Key: "regions", Label: "Regions", Type: "list", Group: "Scope", Help: "Leave empty for every region enabled in the account", Placeholder: "eu-west-2"},
			{Key: "services", Label: "What to read", Type: "multiselect", Options: awsServices, Default: []any{"ec2", "rds", "lambda", "eks", "s3", "elb"}, Group: "Scope"},
			{Key: "bucketPublic", Label: "Check whether each S3 bucket is public", Type: "bool", Default: true, Group: "Scope", Help: "One request per bucket"},
			{Key: "endpointUrl", Label: "Endpoint (testing only)", Type: "url", Group: "Advanced", Help: "Send every request here instead of AWS, such as to LocalStack"},
		},
		Permissions: []adapter.Permission{
			{Name: "ReadOnlyAccess or SecurityAudit", Detail: "Either AWS managed policy is enough. The narrowest set is ec2:DescribeRegions, ec2:DescribeInstances, rds:DescribeDBInstances, lambda:ListFunctions, eks:ListClusters, eks:DescribeCluster, s3:ListAllMyBuckets, s3:GetBucketLocation, s3:GetBucketPolicyStatus, elasticloadbalancing:DescribeLoadBalancers and sts:GetCallerIdentity."},
		},
		Setup: []adapter.Script{{Title: "A read-only user (AWS CLI)", Language: "sh", Body: `aws iam create-user --user-name taisclann-read
aws iam attach-user-policy --user-name taisclann-read --policy-arn arn:aws:iam::aws:policy/SecurityAudit
aws iam create-access-key --user-name taisclann-read`}},
		DocsURL: "https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_sigv-create-signed-request.html",
	}
}

type awsClient struct {
	creds    awsCreds
	endpoint string // override for tests
	hc       *http.Client
	account  string
	now      func() time.Time
}

func newAWS(ctx context.Context, cfg adapter.Config) (*awsClient, error) {
	c := &awsClient{hc: client(2 * time.Minute), now: time.Now}
	if ep := cfg.String("endpointUrl"); ep != "" {
		base, err := httpsBase(ep, "endpoint", true)
		if err != nil {
			return nil, err
		}
		c.endpoint = base
	}
	if strings.HasPrefix(cfg.String("credentials"), "The collector") {
		creds, err := awsAmbientCreds(ctx, c.hc)
		if err != nil {
			return nil, err
		}
		c.creds = creds
	} else {
		c.creds = awsCreds{AccessKeyID: cfg.String("accessKeyId"), SecretAccessKey: cfg.Secret("secretAccessKey")}
		if c.creds.AccessKeyID == "" || c.creds.SecretAccessKey == "" {
			return nil, errors.New("give the access key ID and secret access key")
		}
	}
	if role := cfg.String("roleArn"); role != "" {
		if err := c.assumeRole(ctx, role, cfg.String("externalId")); err != nil {
			return nil, err
		}
	}
	var id struct {
		Result struct {
			Account string `xml:"Account"`
			Arn     string `xml:"Arn"`
		} `xml:"GetCallerIdentityResult"`
	}
	if err := c.query(ctx, "sts", "us-east-1", url.Values{"Action": {"GetCallerIdentity"}, "Version": {"2011-06-15"}}, &id); err != nil {
		return nil, fmt.Errorf("AWS did not accept the credentials: %w", err)
	}
	c.account = id.Result.Account
	return c, nil
}

// awsAmbientCreds reads credentials from the environment, or from the EC2
// instance's role (IMDSv2).
func awsAmbientCreds(ctx context.Context, hc *http.Client) (awsCreds, error) {
	if id := os.Getenv("AWS_ACCESS_KEY_ID"); id != "" {
		return awsCreds{AccessKeyID: id, SecretAccessKey: os.Getenv("AWS_SECRET_ACCESS_KEY"), SessionToken: os.Getenv("AWS_SESSION_TOKEN")}, nil
	}
	const imds = "http://169.254.169.254"
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodPut, imds+"/latest/api/token", nil)
	req.Header.Set("X-aws-ec2-metadata-token-ttl-seconds", "300")
	resp, err := hc.Do(req)
	if err != nil {
		return awsCreds{}, errors.New("no AWS credentials in the collector's environment, and no instance role to use")
	}
	tok, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	resp.Body.Close()
	get := func(path string) ([]byte, error) {
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, imds+path, nil)
		req.Header.Set("X-aws-ec2-metadata-token", string(tok))
		resp, err := hc.Do(req)
		if err != nil {
			return nil, err
		}
		defer resp.Body.Close()
		if resp.StatusCode != 200 {
			return nil, fmt.Errorf("instance metadata: %s", resp.Status)
		}
		return io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	}
	role, err := get("/latest/meta-data/iam/security-credentials/")
	if err != nil || len(bytes.TrimSpace(role)) == 0 {
		return awsCreds{}, errors.New("this instance has no IAM role")
	}
	b, err := get("/latest/meta-data/iam/security-credentials/" + strings.TrimSpace(strings.Split(string(role), "\n")[0]))
	if err != nil {
		return awsCreds{}, err
	}
	var v struct{ AccessKeyId, SecretAccessKey, Token string }
	if err := json.Unmarshal(b, &v); err != nil {
		return awsCreds{}, err
	}
	return awsCreds{AccessKeyID: v.AccessKeyId, SecretAccessKey: v.SecretAccessKey, SessionToken: v.Token}, nil
}

func (c *awsClient) assumeRole(ctx context.Context, role, external string) error {
	q := url.Values{"Action": {"AssumeRole"}, "Version": {"2011-06-15"}, "RoleArn": {role}, "RoleSessionName": {"taisclann"}, "DurationSeconds": {"3600"}}
	if external != "" {
		q.Set("ExternalId", external)
	}
	var r struct {
		Creds struct {
			AccessKeyID     string `xml:"AccessKeyId"`
			SecretAccessKey string `xml:"SecretAccessKey"`
			SessionToken    string `xml:"SessionToken"`
		} `xml:"AssumeRoleResult>Credentials"`
	}
	if err := c.query(ctx, "sts", "us-east-1", q, &r); err != nil {
		return fmt.Errorf("assuming %s: %w", role, err)
	}
	c.creds = awsCreds{AccessKeyID: r.Creds.AccessKeyID, SecretAccessKey: r.Creds.SecretAccessKey, SessionToken: r.Creds.SessionToken}
	return nil
}

func (c *awsClient) host(service, region string) string {
	switch service {
	case "sts":
		return "sts.amazonaws.com"
	case "elb":
		return "elasticloadbalancing." + region + ".amazonaws.com"
	case "s3":
		if region == "us-east-1" {
			return "s3.amazonaws.com"
		}
		return "s3." + region + ".amazonaws.com"
	}
	return service + "." + region + ".amazonaws.com"
}

// do sends a signed request and returns the body.
func (c *awsClient) do(ctx context.Context, method, service, region, path string, query url.Values, body []byte, contentType string) ([]byte, error) {
	signService := service
	if service == "elb" {
		signService = "elasticloadbalancing"
	}
	base := "https://" + c.host(service, region)
	if c.endpoint != "" {
		base = c.endpoint
	}
	u := base + path
	if len(query) > 0 {
		u += "?" + awsCanonicalQuery(query)
	}
	for attempt := 0; ; attempt++ {
		req, err := http.NewRequestWithContext(ctx, method, u, bytes.NewReader(body))
		if err != nil {
			return nil, err
		}
		if contentType != "" {
			req.Header.Set("Content-Type", contentType)
		}
		awsSign(req, body, c.creds, region, signService, c.now())
		resp, err := c.hc.Do(req)
		if err != nil {
			return nil, err
		}
		raw, err := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
		resp.Body.Close()
		if err != nil {
			return nil, err
		}
		throttled := resp.StatusCode == 429 || resp.StatusCode == 503 || bytes.Contains(raw, []byte("<Code>Throttling")) || bytes.Contains(raw, []byte("RequestLimitExceeded"))
		if throttled && attempt < 5 {
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(time.Duration(2<<attempt) * time.Second):
			}
			continue
		}
		if resp.StatusCode/100 != 2 {
			text := awsErrorText(raw)
			return raw, fmt.Errorf("%w (%s)", &apiError{Status: resp.StatusCode, URL: u, Body: text}, firstLine(text))
		}
		return raw, nil
	}
}

func awsErrorText(raw []byte) string {
	var x struct {
		Code    string `xml:"Error>Code"`
		Message string `xml:"Error>Message"`
		Code2   string `xml:"Errors>Error>Code"`
		Msg2    string `xml:"Errors>Error>Message"`
	}
	if xml.Unmarshal(raw, &x) == nil && (x.Code != "" || x.Code2 != "") {
		return strings.TrimSpace(cmpOr(x.Code, x.Code2) + ": " + cmpOr(x.Message, x.Msg2))
	}
	var j struct{ Message, Type string }
	if json.Unmarshal(raw, &j) == nil && j.Message != "" {
		return j.Message
	}
	return string(raw)
}

// query calls a Query API (EC2, RDS, ELB, STS) and decodes its XML.
func (c *awsClient) query(ctx context.Context, service, region string, q url.Values, out any) error {
	raw, err := c.do(ctx, http.MethodPost, service, region, "/", nil, []byte(awsCanonicalQuery(q)), "application/x-www-form-urlencoded; charset=utf-8")
	if err != nil {
		return err
	}
	return xml.Unmarshal(raw, out)
}

func (c *awsClient) json(ctx context.Context, service, region, path string, q url.Values, out any) error {
	raw, err := c.do(ctx, http.MethodGet, service, region, path, q, nil, "")
	if err != nil {
		return err
	}
	return json.Unmarshal(raw, out)
}

func (c *awsClient) regions(ctx context.Context, cfg adapter.Config) ([]string, error) {
	if r := cfg.List("regions"); len(r) > 0 {
		return r, nil
	}
	var v struct {
		Regions []struct {
			Name string `xml:"regionName"`
		} `xml:"regionInfo>item"`
	}
	if err := c.query(ctx, "ec2", "us-east-1", url.Values{"Action": {"DescribeRegions"}, "Version": {"2016-11-15"}}, &v); err != nil {
		return nil, fmt.Errorf("listing regions: %w", err)
	}
	var out []string
	for _, r := range v.Regions {
		out = append(out, r.Name)
	}
	sort.Strings(out)
	return out, nil
}

func (awsAdapter) Check(ctx context.Context, cfg adapter.Config) []adapter.Check {
	ctx, cancel := withTimeout(ctx, time.Minute)
	defer cancel()
	c, err := newAWS(ctx, cfg)
	if err != nil {
		return []adapter.Check{{Name: "Sign in to AWS", Detail: err.Error()}}
	}
	out := []adapter.Check{{Name: "Sign in to AWS", OK: true, Detail: "account " + c.account}}
	regions, err := c.regions(ctx, cfg)
	out = append(out, check("Regions", err, fmt.Sprintf("%d: %s", len(regions), strings.Join(firstN(regions, 6), ", "))))
	if err != nil || len(regions) == 0 {
		return out
	}
	r := regions[0]
	for _, s := range awsWanted(cfg) {
		var err error
		switch s {
		case "ec2":
			var v struct{}
			err = c.query(ctx, "ec2", r, url.Values{"Action": {"DescribeInstances"}, "Version": {"2016-11-15"}, "MaxResults": {"5"}}, &v)
		case "rds":
			var v struct{}
			err = c.query(ctx, "rds", r, url.Values{"Action": {"DescribeDBInstances"}, "Version": {"2014-10-31"}, "MaxRecords": {"20"}}, &v)
		case "lambda":
			var v map[string]any
			err = c.json(ctx, "lambda", r, "/2015-03-31/functions/", url.Values{"MaxItems": {"1"}}, &v)
		case "eks":
			var v map[string]any
			err = c.json(ctx, "eks", r, "/clusters", url.Values{"maxResults": {"1"}}, &v)
		case "s3":
			_, err = c.do(ctx, http.MethodGet, "s3", "us-east-1", "/", nil, nil, "")
		case "elb":
			var v struct{}
			err = c.query(ctx, "elb", r, url.Values{"Action": {"DescribeLoadBalancers"}, "Version": {"2015-12-01"}, "PageSize": {"1"}}, &v)
		}
		out = append(out, check(strings.ToUpper(s)+" in "+r, err, "readable"))
	}
	return out
}

func firstN(s []string, n int) []string {
	if len(s) > n {
		return append(s[:n:n], "…")
	}
	return s
}

func awsWanted(cfg adapter.Config) []string {
	if l := cfg.List("services"); len(l) > 0 {
		return l
	}
	return awsServices
}

func tagName(tags []awsTag) string {
	for _, t := range tags {
		if t.Key == "Name" {
			return strings.TrimSpace(t.Value)
		}
	}
	return ""
}

type awsTag struct {
	Key   string `xml:"key"`
	Value string `xml:"value"`
}

func (awsAdapter) Collect(ctx context.Context, cfg adapter.Config, out adapter.Emitter) (adapter.Result, error) {
	c, err := newAWS(ctx, cfg)
	if err != nil {
		return adapter.Result{}, err
	}
	regions, err := c.regions(ctx, cfg)
	if err != nil {
		return adapter.Result{}, err
	}
	acctKey := "aws:account:" + c.account
	in := []Relation{{Type: "hosted_in", ToType: "cloud_account", ToKey: acctKey}}
	var mu sync.Mutex
	var items []Item
	var warns []string
	add := func(it Item) {
		mu.Lock()
		items = append(items, it)
		mu.Unlock()
	}
	warn := func(f string, a ...any) {
		mu.Lock()
		warns = append(warns, fmt.Sprintf(f, a...))
		mu.Unlock()
	}
	wanted := map[string]bool{}
	for _, s := range awsWanted(cfg) {
		wanted[s] = true
	}
	types := map[string]bool{"cloud_account": true}
	for s, t := range map[string]string{"ec2": "server", "rds": "database", "lambda": "application", "eks": "cluster", "elb": "network_device", "s3": "database"} {
		if wanted[s] {
			types[t] = true
		}
	}
	failed := map[string]bool{}
	fail := func(t string) {
		mu.Lock()
		failed[t] = true
		mu.Unlock()
	}
	sem := make(chan struct{}, 4)
	var wg sync.WaitGroup
	for _, region := range regions {
		wg.Add(1)
		sem <- struct{}{}
		go func(region string) {
			defer wg.Done()
			defer func() { <-sem }()
			arn := func(svc, res string) string { return "arn:aws:" + svc + ":" + region + ":" + c.account + ":" + res }
			if wanted["ec2"] {
				next := ""
				for {
					q := url.Values{"Action": {"DescribeInstances"}, "Version": {"2016-11-15"}, "MaxResults": {"500"}}
					if next != "" {
						q.Set("NextToken", next)
					}
					var v struct {
						Reservations []struct {
							Instances []struct {
								ID              string   `xml:"instanceId"`
								Type            string   `xml:"instanceType"`
								State           string   `xml:"instanceState>name"`
								PrivateIP       string   `xml:"privateIpAddress"`
								PublicIP        string   `xml:"ipAddress"`
								PrivateDNS      string   `xml:"privateDnsName"`
								PlatformDetails string   `xml:"platformDetails"`
								Platform        string   `xml:"platform"`
								Arch            string   `xml:"architecture"`
								AZ              string   `xml:"placement>availabilityZone"`
								Launch          string   `xml:"launchTime"`
								Cores           float64  `xml:"cpuOptions>coreCount"`
								Threads         float64  `xml:"cpuOptions>threadsPerCore"`
								Tags            []awsTag `xml:"tagSet>item"`
							} `xml:"instancesSet>item"`
						} `xml:"reservationSet>item"`
						Next string `xml:"nextToken"`
					}
					if err := c.query(ctx, "ec2", region, q, &v); err != nil {
						warn("EC2 in %s: %v", region, err)
						fail("server")
						break
					}
					for _, r := range v.Reservations {
						for _, i := range r.Instances {
							if i.State == "terminated" {
								continue
							}
							name := cmpOr(tagName(i.Tags), i.ID)
							osName := cmpOr(i.PlatformDetails, map[bool]string{true: "Windows", false: "Linux/UNIX"}[i.Platform == "windows"])
							d := compact(map[string]any{"name": name, "kind": "Cloud instance", "cloudResourceId": arn("ec2", "instance/"+i.ID),
								"instanceType": i.Type, "cloudState": i.State, "ipAddress": i.PrivateIP, "publicIp": i.PublicIP, "os": osName,
								"architecture": i.Arch, "location": i.AZ, "fqdn": i.PrivateDNS})
							if i.Cores > 0 {
								d["cpu"] = i.Cores * max(i.Threads, 1)
							}
							m := []Match{{Field: "cloudResourceId", Value: arn("ec2", "instance/"+i.ID)}, {Field: "name", Value: name}}
							if i.PrivateIP != "" {
								m = append(m, Match{Field: "ipAddress", Value: i.PrivateIP})
							}
							add(Item{Type: "server", Key: "aws:ec2:" + i.ID, Data: d, Match: m, Relations: in})
						}
					}
					if v.Next == "" {
						break
					}
					next = v.Next
				}
			}
			if wanted["rds"] {
				marker := ""
				for {
					q := url.Values{"Action": {"DescribeDBInstances"}, "Version": {"2014-10-31"}, "MaxRecords": {"100"}}
					if marker != "" {
						q.Set("Marker", marker)
					}
					var v struct {
						DBs []struct {
							ID        string  `xml:"DBInstanceIdentifier"`
							Class     string  `xml:"DBInstanceClass"`
							Engine    string  `xml:"Engine"`
							Version   string  `xml:"EngineVersion"`
							Status    string  `xml:"DBInstanceStatus"`
							Address   string  `xml:"Endpoint>Address"`
							Port      string  `xml:"Endpoint>Port"`
							Storage   float64 `xml:"AllocatedStorage"`
							Public    bool    `xml:"PubliclyAccessible"`
							Encrypted bool    `xml:"StorageEncrypted"`
							MultiAZ   bool    `xml:"MultiAZ"`
							Arn       string  `xml:"DBInstanceArn"`
						} `xml:"DescribeDBInstancesResult>DBInstances>DBInstance"`
						Marker string `xml:"DescribeDBInstancesResult>Marker"`
					}
					if err := c.query(ctx, "rds", region, q, &v); err != nil {
						warn("RDS in %s: %v", region, err)
						fail("database")
						break
					}
					for _, d := range v.DBs {
						ep := d.Address
						if ep != "" && d.Port != "" {
							ep += ":" + d.Port
						}
						add(Item{Type: "database", Key: "aws:rds:" + d.Arn, Relations: in,
							Match: []Match{{Field: "cloudResourceId", Value: d.Arn}, {Field: "name", Value: d.ID}},
							Data: compact(map[string]any{"name": d.ID, "engine": awsEngine(d.Engine), "engineVersion": d.Version, "cloudResourceId": d.Arn,
								"endpoint": ep, "sizeGb": d.Storage, "publiclyAccessible": yesNo(d.Public), "encryptedAtRest": yesNo(d.Encrypted),
								"instanceClass": d.Class, "status": d.Status, "multiAz": yesNo(d.MultiAZ)})})
					}
					if v.Marker == "" {
						break
					}
					marker = v.Marker
				}
			}
			if wanted["lambda"] {
				marker := ""
				for {
					q := url.Values{"MaxItems": {"50"}}
					if marker != "" {
						q.Set("Marker", marker)
					}
					var v struct {
						Functions []struct {
							FunctionName, FunctionArn, Runtime, Description, LastModified string
							MemorySize                                                     float64
						}
						NextMarker string
					}
					if err := c.json(ctx, "lambda", region, "/2015-03-31/functions/", q, &v); err != nil {
						warn("Lambda in %s: %v", region, err)
						fail("application")
						break
					}
					for _, f := range v.Functions {
						add(Item{Type: "application", Key: "aws:lambda:" + f.FunctionArn, Relations: in,
							Match: []Match{{Field: "cloudResourceId", Value: f.FunctionArn}},
							Data: compact(map[string]any{"name": f.FunctionName, "description": f.Description, "hosting": "PaaS", "vendor": "Amazon Web Services",
								"cloudResourceId": f.FunctionArn, "runtime": f.Runtime, "platform": "AWS Lambda"})})
					}
					if v.NextMarker == "" {
						break
					}
					marker = v.NextMarker
				}
			}
			if wanted["eks"] {
				var v struct {
					Clusters []string `json:"clusters"`
				}
				if err := c.json(ctx, "eks", region, "/clusters", url.Values{"maxResults": {"100"}}, &v); err != nil {
					warn("EKS in %s: %v", region, err)
					fail("cluster")
				}
				for _, name := range v.Clusters {
					var d struct {
						Cluster struct {
							Name, Arn, Version, Status, Endpoint string
						} `json:"cluster"`
					}
					if err := c.json(ctx, "eks", region, "/clusters/"+url.PathEscape(name), nil, &d); err != nil {
						warn("EKS cluster %s: %v", name, err)
						continue
					}
					add(Item{Type: "cluster", Key: "aws:eks:" + d.Cluster.Arn, Relations: in,
						Match: []Match{{Field: "cloudResourceId", Value: d.Cluster.Arn}, {Field: "name", Value: d.Cluster.Name}},
						Data: compact(map[string]any{"name": d.Cluster.Name, "kind": "Kubernetes", "version": d.Cluster.Version, "location": region,
							"cloudResourceId": d.Cluster.Arn, "status": d.Cluster.Status})})
				}
			}
			if wanted["elb"] {
				marker := ""
				for {
					q := url.Values{"Action": {"DescribeLoadBalancers"}, "Version": {"2015-12-01"}, "PageSize": {"400"}}
					if marker != "" {
						q.Set("Marker", marker)
					}
					var v struct {
						LBs []struct {
							Arn    string `xml:"LoadBalancerArn"`
							Name   string `xml:"LoadBalancerName"`
							DNS    string `xml:"DNSName"`
							Scheme string `xml:"Scheme"`
							Type   string `xml:"Type"`
							State  string `xml:"State>Code"`
						} `xml:"DescribeLoadBalancersResult>LoadBalancers>member"`
						Next string `xml:"DescribeLoadBalancersResult>NextMarker"`
					}
					if err := c.query(ctx, "elb", region, q, &v); err != nil {
						warn("load balancers in %s: %v", region, err)
						fail("network_device")
						break
					}
					for _, l := range v.LBs {
						add(Item{Type: "network_device", Key: "aws:elb:" + l.Arn, Relations: in,
							Match: []Match{{Field: "cloudResourceId", Value: l.Arn}},
							Data: compact(map[string]any{"name": l.Name, "kind": "Load balancer", "make": "AWS " + strings.ToUpper(l.Type[:min(1, len(l.Type))]) + l.Type[min(1, len(l.Type)):] + " Load Balancer",
								"location": region, "dnsName": l.DNS, "exposure": map[string]string{"internet-facing": "Internet", "internal": "Internal"}[l.Scheme],
								"cloudResourceId": l.Arn, "status": l.State})})
					}
					if v.Next == "" {
						break
					}
					marker = v.Next
				}
			}
		}(region)
	}
	wg.Wait()
	if wanted["s3"] {
		if err := c.buckets(ctx, cfg, in, add); err != nil {
			warn("S3: %v", err)
			fail("database")
		}
	}
	add(Item{Type: "cloud_account", Key: acctKey, Match: []Match{{Field: "accountId", Value: c.account}},
		Data: map[string]any{"name": "AWS " + c.account, "provider": "AWS", "accountId": c.account, "regions": toAnyList(regions)}})
	if err := emitAll(out, items); err != nil {
		return adapter.Result{}, err
	}
	var complete []string
	for t := range types {
		if !failed[t] {
			complete = append(complete, t)
		}
	}
	sort.Strings(complete)
	sort.Strings(warns)
	return adapter.Result{Types: complete, Warnings: warns}, nil
}

func awsEngine(e string) string {
	switch {
	case strings.HasPrefix(e, "aurora-postgresql"):
		return "Aurora PostgreSQL"
	case strings.HasPrefix(e, "aurora"):
		return "Aurora MySQL"
	case e == "postgres":
		return "PostgreSQL"
	case e == "mysql":
		return "MySQL"
	case e == "mariadb":
		return "MariaDB"
	case strings.HasPrefix(e, "sqlserver"):
		return "Microsoft SQL Server"
	case strings.HasPrefix(e, "oracle"):
		return "Oracle Database"
	}
	return e
}

func (c *awsClient) buckets(ctx context.Context, cfg adapter.Config, in []Relation, add func(Item)) error {
	raw, err := c.do(ctx, http.MethodGet, "s3", "us-east-1", "/", nil, nil, "")
	if err != nil {
		return err
	}
	var v struct {
		Buckets []struct {
			Name    string `xml:"Name"`
			Created string `xml:"CreationDate"`
			Region  string `xml:"BucketRegion"`
		} `xml:"Buckets>Bucket"`
	}
	if err := xml.Unmarshal(raw, &v); err != nil {
		return err
	}
	checkPublic := true
	if x, set := cfg.Values["bucketPublic"]; set {
		checkPublic = x == true
	}
	for i, b := range v.Buckets {
		region := b.Region
		if region == "" {
			if raw, err := c.do(ctx, http.MethodGet, "s3", "us-east-1", "/"+b.Name, url.Values{"location": {""}}, nil, ""); err == nil {
				var loc struct {
					Region string `xml:",chardata"`
				}
				_ = xml.Unmarshal(raw, &loc)
				region = cmpOr(strings.TrimSpace(loc.Region), "us-east-1")
			}
		}
		arn := "arn:aws:s3:::" + b.Name
		d := map[string]any{"name": b.Name, "engine": "Amazon S3", "cloudResourceId": arn, "location": region}
		if checkPublic && i < 2000 && region != "" {
			raw, err := c.do(ctx, http.MethodGet, "s3", region, "/"+b.Name, url.Values{"policyStatus": {""}}, nil, "")
			switch {
			case err == nil:
				var ps struct {
					Public bool `xml:"IsPublic"`
				}
				_ = xml.Unmarshal(raw, &ps)
				d["publiclyAccessible"] = yesNo(ps.Public)
			case isStatus(err, 404):
				d["publiclyAccessible"] = "No" // no bucket policy
			}
		}
		add(Item{Type: "database", Key: "aws:s3:" + b.Name, Data: compact(d), Relations: in,
			Match: []Match{{Field: "cloudResourceId", Value: arn}}})
	}
	return nil
}
