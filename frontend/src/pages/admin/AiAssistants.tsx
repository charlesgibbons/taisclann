import { Link } from 'react-router-dom'
import { useApp } from '../../context'

const TOOLS: [string, string][] = [
  ['search', 'Find records by name or code across every type'],
  ['explain', 'What a record is for: its details, owners, open findings and the paths up to the capabilities and divisions that rely on it'],
  ['impact', 'Everything affected if it fails, with the highest criticality, special category data, owners and a stake score'],
  ['depends_on', 'Everything it needs, down to servers, networks and suppliers'],
  ['findings', 'Open risks ranked by what is at stake, optionally for one part of the organisation'],
  ['who_owns', 'The people and teams accountable for it, and for what depends on it'],
  ['organisation', 'A division or team: what sits below it, the applications it uses and owns, and the risks that reach it'],
  ['provenance', 'Who or what set each field, and when'],
  ['propose', 'Suggest a record or change, which waits in the review queue for a person (needs ingest:write)'],
]

export default function AiAssistants() {
  const { can } = useApp()
  const url = `${window.location.origin}/api/mcp`
  return (
    <div>
      <div className="page-head">
        <div>
          <h1>AI assistants</h1>
          <p className="muted">
            Taisclann is an MCP server: AI assistants such as Claude, ChatGPT, Microsoft Copilot Studio or n8n&apos;s AI agent can ask it about the estate.
            Every answer carries what each record is for, so an assistant can explain impact, not just list facts.
          </p>
        </div>
      </div>

      <section className="card">
        <h2>1. Make a token for the assistant</h2>
        <p>
          {can('tokens:manage') ? <Link to="/admin/tokens">Under API tokens</Link> : 'Under API tokens'}, make a service account for the assistant and give its token
          {' '}<code>inventory:read</code> and <code>findings:read</code>. Add <code>ingest:write</code> only if it may suggest changes for review.
          The assistant sees exactly what the token can read, and every tool it calls is in the <Link to="/admin/audit">audit log</Link>.
        </p>
      </section>

      <section className="card">
        <h2>2. Connect the assistant</h2>
        <p>Any MCP client that speaks Streamable HTTP and sends a bearer token can connect:</p>
        <dl className="facts">
          <div><dt>Address</dt><dd><code>{url}</code></dd></div>
          <div><dt>Header</dt><dd><code>Authorization: Bearer tc_…</code></dd></div>
        </dl>
        <h3>Claude Code</h3>
        <pre className="code">{`claude mcp add --transport http taisclann ${url} --header "Authorization: Bearer tc_…"`}</pre>
        <h3>n8n</h3>
        <p className="small">Add an <strong>MCP Client Tool</strong> to an AI Agent node, with this address, HTTP Streamable as its transport and Bearer authentication with the token.</p>
        <p className="muted small">
          The assistant&apos;s answers pass through its AI provider. Check that your data processing agreement with that provider covers what the token can read,
          and give the token no more than the assistant needs.
        </p>
      </section>

      <section className="card">
        <h2>What it can ask</h2>
        <div className="table-wrap">
          <table className="table">
            <thead><tr><th>Tool</th><th>Answers</th></tr></thead>
            <tbody>{TOOLS.map(([n, d]) => <tr key={n}><td><code>{n}</code></td><td>{d}</td></tr>)}</tbody>
          </table>
        </div>
        <p className="muted small">Every tool only reads, except propose, which never changes the register: a person approves or rejects each suggestion in the review queue.</p>
      </section>

      <section className="card">
        <h2>Discovering through other MCP servers</h2>
        <p>
          The other way round, Taisclann can discover from MCP servers such as Steampipe&apos;s, GitHub&apos;s or a cloud provider&apos;s:
          a collector makes fixed, read-only tool calls on a schedule and maps the answers to fact sheets, which wait for review like any other source.
          {can('ingest:review') && <> Add one under <Link to="/discovery/setup">Discovery</Link>: <em>Steampipe, through its MCP server</em> or <em>Any MCP server</em>.</>}
        </p>
      </section>
    </div>
  )
}
