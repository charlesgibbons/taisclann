package adapters_test

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"github.com/charlesgibbons/taisclann/backend/internal/adapter"
)

var credScope = regexp.MustCompile(`Credential=([^/]+)/\d{8}/([^/]+)/([^/]+)/aws4_request`)

// A fake AWS that checks each request is signed, for the right region and
// service, and answers like EC2, RDS, Lambda, EKS, S3, ELB and STS.
func TestAWSAdapter(t *testing.T) {
	srv := fake(t, func(w http.ResponseWriter, r *http.Request) {
		m := credScope.FindStringSubmatch(r.Header.Get("Authorization"))
		if m == nil || m[1] != "AKIATEST" || r.Header.Get("X-Amz-Date") == "" {
			w.WriteHeader(403)
			io.WriteString(w, `<ErrorResponse><Error><Code>SignatureDoesNotMatch</Code><Message>bad</Message></Error></ErrorResponse>`)
			return
		}
		region, service := m[2], m[3]
		body, _ := io.ReadAll(r.Body)
		q, _ := url.ParseQuery(string(body))
		action := q.Get("Action")
		switch {
		case service == "sts" && action == "GetCallerIdentity":
			io.WriteString(w, `<GetCallerIdentityResponse><GetCallerIdentityResult><Arn>arn:aws:iam::123456789012:user/ro</Arn><Account>123456789012</Account></GetCallerIdentityResult></GetCallerIdentityResponse>`)
		case service == "ec2" && action == "DescribeRegions":
			io.WriteString(w, `<DescribeRegionsResponse><regionInfo><item><regionName>eu-west-2</regionName></item><item><regionName>us-east-1</regionName></item></regionInfo></DescribeRegionsResponse>`)
		case service == "ec2" && action == "DescribeInstances":
			if region != "eu-west-2" {
				io.WriteString(w, `<DescribeInstancesResponse><reservationSet/></DescribeInstancesResponse>`)
				return
			}
			if q.Get("NextToken") == "" && q.Get("MaxResults") == "500" {
				io.WriteString(w, `<DescribeInstancesResponse><reservationSet><item><instancesSet><item><instanceId>i-0abc</instanceId><instanceType>m5.large</instanceType>
<instanceState><name>running</name></instanceState><privateIpAddress>10.10.0.5</privateIpAddress><ipAddress>18.1.2.3</ipAddress><platformDetails>Linux/UNIX</platformDetails>
<placement><availabilityZone>eu-west-2a</availabilityZone></placement><cpuOptions><coreCount>1</coreCount><threadsPerCore>2</threadsPerCore></cpuOptions>
<tagSet><item><key>Name</key><value>epr-web-01</value></item></tagSet></item></instancesSet></item></reservationSet><nextToken>p2</nextToken></DescribeInstancesResponse>`)
				return
			}
			io.WriteString(w, `<DescribeInstancesResponse><reservationSet><item><instancesSet><item><instanceId>i-0def</instanceId><instanceState><name>stopped</name></instanceState><platform>windows</platform></item>
<item><instanceId>i-gone</instanceId><instanceState><name>terminated</name></instanceState></item></instancesSet></item></reservationSet></DescribeInstancesResponse>`)
		case service == "rds":
			if region != "eu-west-2" {
				io.WriteString(w, `<DescribeDBInstancesResponse><DescribeDBInstancesResult><DBInstances/></DescribeDBInstancesResult></DescribeDBInstancesResponse>`)
				return
			}
			io.WriteString(w, `<DescribeDBInstancesResponse><DescribeDBInstancesResult><DBInstances><DBInstance><DBInstanceIdentifier>epr-db</DBInstanceIdentifier>
<Engine>postgres</Engine><EngineVersion>15.4</EngineVersion><Endpoint><Address>epr-db.x.rds.amazonaws.com</Address><Port>5432</Port></Endpoint>
<AllocatedStorage>200</AllocatedStorage><PubliclyAccessible>true</PubliclyAccessible><StorageEncrypted>true</StorageEncrypted>
<DBInstanceArn>arn:aws:rds:eu-west-2:123456789012:db:epr-db</DBInstanceArn></DBInstance></DBInstances></DescribeDBInstancesResult></DescribeDBInstancesResponse>`)
		case service == "lambda":
			if region != "eu-west-2" {
				writeJSON(w, map[string]any{"Functions": []any{}})
				return
			}
			writeJSON(w, map[string]any{"Functions": []any{map[string]any{"FunctionName": "nightly-export", "FunctionArn": "arn:aws:lambda:eu-west-2:123456789012:function:nightly-export", "Runtime": "python3.12"}}})
		case service == "eks" && r.URL.Path == "/clusters":
			if region != "eu-west-2" {
				writeJSON(w, map[string]any{"clusters": []any{}})
				return
			}
			writeJSON(w, map[string]any{"clusters": []string{"platform"}})
		case service == "eks" && r.URL.Path == "/clusters/platform":
			writeJSON(w, map[string]any{"cluster": map[string]any{"name": "platform", "arn": "arn:aws:eks:eu-west-2:123456789012:cluster/platform", "version": "1.29", "status": "ACTIVE"}})
		case service == "elasticloadbalancing":
			if region != "eu-west-2" {
				io.WriteString(w, `<DescribeLoadBalancersResponse><DescribeLoadBalancersResult><LoadBalancers/></DescribeLoadBalancersResult></DescribeLoadBalancersResponse>`)
				return
			}
			io.WriteString(w, `<DescribeLoadBalancersResponse><DescribeLoadBalancersResult><LoadBalancers><member><LoadBalancerArn>arn:aws:elasticloadbalancing:eu-west-2:123456789012:loadbalancer/app/epr/1</LoadBalancerArn>
<LoadBalancerName>epr</LoadBalancerName><DNSName>epr-1.eu-west-2.elb.amazonaws.com</DNSName><Scheme>internet-facing</Scheme><Type>application</Type></member></LoadBalancers></DescribeLoadBalancersResult></DescribeLoadBalancersResponse>`)
		case service == "s3":
			if r.Header.Get("X-Amz-Content-Sha256") == "" {
				w.WriteHeader(400)
				return
			}
			switch {
			case r.URL.Path == "/":
				io.WriteString(w, `<ListAllMyBucketsResult><Buckets><Bucket><Name>trust-backups</Name><BucketRegion>eu-west-2</BucketRegion></Bucket><Bucket><Name>public-site</Name></Bucket></Buckets></ListAllMyBucketsResult>`)
			case r.URL.Path == "/public-site" && r.URL.Query().Has("location"):
				io.WriteString(w, `<LocationConstraint>eu-west-1</LocationConstraint>`)
			case r.URL.Path == "/public-site" && r.URL.Query().Has("policyStatus"):
				if region != "eu-west-1" {
					w.WriteHeader(301)
					return
				}
				io.WriteString(w, `<PolicyStatus><IsPublic>true</IsPublic></PolicyStatus>`)
			case r.URL.Path == "/trust-backups" && r.URL.Query().Has("policyStatus"):
				w.WriteHeader(404)
				io.WriteString(w, `<Error><Code>NoSuchBucketPolicy</Code></Error>`)
			default:
				w.WriteHeader(404)
			}
		default:
			t.Errorf("unexpected %s %s %s %s", service, region, r.URL.Path, action)
			w.WriteHeader(400)
		}
	})
	items := byKey(run(t, "aws", adapter.Config{Values: map[string]any{"accessKeyId": "AKIATEST", "endpointUrl": srv.URL},
		Secrets: map[string]string{"secretAccessKey": "secret"}}))
	web := items["server/aws:ec2:i-0abc"]
	if web.Data["name"] != "epr-web-01" || web.Data["ipAddress"] != "10.10.0.5" || web.Data["cpu"] != 2.0 || web.Data["cloudResourceId"] != "arn:aws:ec2:eu-west-2:123456789012:instance/i-0abc" ||
		web.Relations[0].ToKey != "aws:account:123456789012" {
		t.Fatalf("instance %+v", web)
	}
	if items["server/aws:ec2:i-0def"].Data["os"] != "Windows" || items["server/aws:ec2:i-gone"].Key != "" {
		t.Fatal("second page, or terminated instance")
	}
	db := items["database/aws:rds:arn:aws:rds:eu-west-2:123456789012:db:epr-db"]
	if db.Data["engine"] != "PostgreSQL" || db.Data["engineVersion"] != "15.4" || db.Data["publiclyAccessible"] != "Yes" || db.Data["endpoint"] != "epr-db.x.rds.amazonaws.com:5432" {
		t.Fatalf("rds %+v", db.Data)
	}
	if items["database/aws:s3:public-site"].Data["publiclyAccessible"] != "Yes" || items["database/aws:s3:trust-backups"].Data["publiclyAccessible"] != "No" {
		t.Fatal("buckets")
	}
	if items["cluster/aws:eks:arn:aws:eks:eu-west-2:123456789012:cluster/platform"].Data["version"] != "1.29" ||
		items["application/aws:lambda:arn:aws:lambda:eu-west-2:123456789012:function:nightly-export"].Data["platform"] != "AWS Lambda" ||
		items["network_device/aws:elb:arn:aws:elasticloadbalancing:eu-west-2:123456789012:loadbalancer/app/epr/1"].Data["exposure"] != "Internet" {
		t.Fatal("eks, lambda or elb")
	}
	if acct := items["cloud_account/aws:account:123456789012"]; acct.Data["provider"] != "AWS" || len(acct.Data["regions"].([]any)) != 2 {
		t.Fatalf("account %+v", acct.Data)
	}
	// A wrong key is refused at sign-in.
	a, _ := adapter.Get("aws")
	checks := a.Check(t.Context(), adapter.Config{Values: map[string]any{"accessKeyId": "AKIAWRONG", "endpointUrl": srv.URL}, Secrets: map[string]string{"secretAccessKey": "x"}})
	if checks[0].OK || !strings.Contains(checks[0].Detail, "SignatureDoesNotMatch") {
		t.Fatalf("wrong key: %+v", checks)
	}
}

func TestAzureAdapter(t *testing.T) {
	const tenant = "tenant-1"
	srv := fake(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/"+tenant+"/oauth2/v2.0/token" {
			_ = r.ParseForm()
			if r.PostForm.Get("client_secret") != "s" || !strings.HasSuffix(r.PostForm.Get("scope"), "/.default") {
				http.Error(w, `{"error":"invalid_client"}`, 401)
				return
			}
			writeJSON(w, map[string]any{"access_token": "arm-token"})
			return
		}
		if r.Header.Get("Authorization") != "Bearer arm-token" || r.URL.Path != "/providers/Microsoft.ResourceGraph/resources" {
			http.Error(w, "no", 401)
			return
		}
		var body struct {
			Query   string         `json:"query"`
			Options map[string]any `json:"options"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		switch {
		case strings.HasPrefix(body.Query, "ResourceContainers"):
			writeJSON(w, map[string]any{"data": []any{map[string]any{"subscriptionId": "sub-1", "name": "Production"}}})
		case strings.Contains(body.Query, "networkinterfaces"):
			writeJSON(w, map[string]any{"data": []any{map[string]any{"vm": "/subscriptions/sub-1/resourcegroups/rg/providers/microsoft.compute/virtualmachines/vm1", "ip": "10.20.0.4"}}})
		default:
			if body.Options["$skipToken"] == nil {
				writeJSON(w, map[string]any{"$skipToken": "next", "data": []any{
					map[string]any{"id": "/subscriptions/sub-1/resourceGroups/rg/providers/Microsoft.Compute/virtualMachines/vm1", "name": "vm1", "type": "microsoft.compute/virtualmachines",
						"location": "uksouth", "subscriptionId": "sub-1", "resourceGroup": "rg", "properties": map[string]any{
							"hardwareProfile": map[string]any{"vmSize": "Standard_D4s_v5"}, "osProfile": map[string]any{"computerName": "EPR-APP-01"},
							"storageProfile": map[string]any{"imageReference": map[string]any{"offer": "WindowsServer", "sku": "2022-datacenter"}, "osDisk": map[string]any{"osType": "Windows"}}}},
					map[string]any{"id": "/subscriptions/sub-1/resourceGroups/rg/providers/Microsoft.Sql/servers/sql1/databases/master", "name": "master", "type": "microsoft.sql/servers/databases", "subscriptionId": "sub-1"},
					map[string]any{"id": "/subscriptions/sub-1/resourceGroups/rg/providers/Microsoft.Sql/servers/sql1/databases/epr", "name": "epr", "type": "microsoft.sql/servers/databases", "location": "uksouth", "subscriptionId": "sub-1"},
				}})
				return
			}
			writeJSON(w, map[string]any{"data": []any{
				map[string]any{"id": "/subscriptions/sub-1/resourceGroups/rg/providers/Microsoft.ContainerService/managedClusters/aks1", "name": "aks1", "type": "microsoft.containerservice/managedclusters",
					"location": "uksouth", "subscriptionId": "sub-1", "properties": map[string]any{"kubernetesVersion": "1.30.3", "agentPoolProfiles": []any{map[string]any{"count": 3.0}, map[string]any{"count": 2.0}}}},
				map[string]any{"id": "/subscriptions/sub-1/resourceGroups/rg/providers/Microsoft.Storage/storageAccounts/stpublic", "name": "stpublic", "type": "microsoft.storage/storageaccounts",
					"location": "uksouth", "subscriptionId": "sub-1", "properties": map[string]any{"allowBlobPublicAccess": true}},
			}})
		}
	})
	items := byKey(run(t, "azure", adapter.Config{Values: map[string]any{"tenantId": tenant, "clientId": "c", "authorityUrl": srv.URL, "managementUrl": srv.URL},
		Secrets: map[string]string{"clientSecret": "s"}}))
	vm := items["server/azure:/subscriptions/sub-1/resourcegroups/rg/providers/microsoft.compute/virtualmachines/vm1"]
	if vm.Data["name"] != "epr-app-01" || vm.Data["os"] != "WindowsServer 2022-datacenter" || vm.Data["ipAddress"] != "10.20.0.4" || vm.Data["instanceType"] != "Standard_D4s_v5" {
		t.Fatalf("vm %+v", vm.Data)
	}
	if items["database/azure:/subscriptions/sub-1/resourcegroups/rg/providers/microsoft.sql/servers/sql1/databases/epr"].Data["name"] != "sql1/epr" ||
		items["database/azure:/subscriptions/sub-1/resourcegroups/rg/providers/microsoft.sql/servers/sql1/databases/master"].Key != "" {
		t.Fatal("sql databases")
	}
	if items["cluster/azure:/subscriptions/sub-1/resourcegroups/rg/providers/microsoft.containerservice/managedclusters/aks1"].Data["hosts"] != 5.0 ||
		items["database/azure:/subscriptions/sub-1/resourcegroups/rg/providers/microsoft.storage/storageaccounts/stpublic"].Data["publiclyAccessible"] != "Yes" {
		t.Fatal("second page")
	}
	if s := items["cloud_account/azure:subscription:sub-1"]; s.Data["name"] != "Production" || s.Data["provider"] != "Azure" {
		t.Fatalf("subscription %+v", s.Data)
	}
}

func TestGoogleCloudAdapter(t *testing.T) {
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	der, _ := x509.MarshalPKCS8PrivateKey(key)
	var base string
	srv := fake(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/token" {
			_ = r.ParseForm()
			parts := strings.Split(r.Form.Get("assertion"), ".")
			if len(parts) != 3 {
				http.Error(w, `{"error":"invalid_grant"}`, 400)
				return
			}
			writeJSON(w, map[string]any{"access_token": "gcp-token"})
			return
		}
		if r.Header.Get("Authorization") != "Bearer gcp-token" || r.URL.Path != "/v1/organizations/42:searchAllResources" {
			http.Error(w, "{}", 403)
			return
		}
		if r.URL.Query().Get("pageToken") == "" {
			writeJSON(w, map[string]any{"nextPageToken": "p2", "results": []any{
				map[string]any{"name": "//cloudresourcemanager.googleapis.com/projects/111", "assetType": "cloudresourcemanager.googleapis.com/Project", "project": "projects/111",
					"displayName": "Patient Portal", "additionalAttributes": map[string]any{"projectId": "patient-portal"}},
				map[string]any{"name": "//compute.googleapis.com/projects/patient-portal/zones/europe-west2-a/instances/web-1", "assetType": "compute.googleapis.com/Instance",
					"project": "projects/111", "displayName": "web-1", "location": "europe-west2-a", "state": "RUNNING",
					"additionalAttributes": map[string]any{"machineType": "https://www.googleapis.com/compute/v1/projects/patient-portal/zones/europe-west2-a/machineTypes/e2-standard-4", "internalIPs": []any{"10.154.0.2"}, "externalIPs": []any{"34.1.1.1"}}},
			}})
			return
		}
		writeJSON(w, map[string]any{"results": []any{
			map[string]any{"name": "//sqladmin.googleapis.com/projects/patient-portal/instances/portal-db", "assetType": "sqladmin.googleapis.com/Instance", "project": "projects/111",
				"displayName": "portal-db", "location": "europe-west2", "additionalAttributes": map[string]any{"databaseVersion": "POSTGRES_15"}},
			map[string]any{"name": "//run.googleapis.com/projects/patient-portal/locations/europe-west2/services/api", "assetType": "run.googleapis.com/Service", "project": "projects/111", "displayName": "api", "location": "europe-west2"},
		}})
	})
	base = srv.URL
	keyJSON, _ := json.Marshal(map[string]any{"client_email": "ro@p.iam.gserviceaccount.com", "token_uri": base + "/token",
		"private_key": string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))})
	items := byKey(run(t, "gcp", adapter.Config{Values: map[string]any{"scope": "organizations/42", "apiUrl": base}, Secrets: map[string]string{"serviceAccountKey": string(keyJSON)}}))
	vm := items["server/gcp:compute.googleapis.com/projects/patient-portal/zones/europe-west2-a/instances/web-1"]
	if vm.Data["instanceType"] != "e2-standard-4" || vm.Data["ipAddress"] != "10.154.0.2" || vm.Data["publicIp"] != "34.1.1.1" || vm.Relations[0].ToKey != "gcp:project:111" {
		t.Fatalf("instance %+v", vm)
	}
	if d := items["database/gcp:sqladmin.googleapis.com/projects/patient-portal/instances/portal-db"]; d.Data["engine"] != "PostgreSQL" || d.Data["engineVersion"] != "15" {
		t.Fatalf("sql %+v", d.Data)
	}
	if items["application/gcp:run.googleapis.com/projects/patient-portal/locations/europe-west2/services/api"].Data["platform"] != "Cloud Run" {
		t.Fatal("cloud run")
	}
	if p := items["cloud_account/gcp:project:111"]; p.Data["name"] != "Patient Portal" || p.Data["accountId"] != "patient-portal" {
		t.Fatalf("project %+v", p.Data)
	}
}
