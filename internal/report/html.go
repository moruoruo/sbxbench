package report

import (
	"html/template"
	"io"

	"github.com/moruoruo/sbxbench/internal/model"
)

const htmlTemplate = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>sbxbench — Windows Agent Sandbox Benchmark</title>
<style>
  :root { --bg:#0d1117; --card:#161b22; --card-alt:#1f242c; --border:#30363d; --text:#e6edf3; --muted:#8b949e; --green:#3fb950; --red:#f85149; --yellow:#d29922; --blue:#58a6ff; }
  * { box-sizing:border-box; }
  body { margin:0; padding:32px; font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif; background:var(--bg); color:var(--text); max-width:1400px; margin-inline:auto; }
  h1 { margin:0 0 6px; font-size:24px; letter-spacing:-0.01em; }
  .meta { color:var(--muted); font-size:13px; margin-bottom:24px; }
  .cards { display:grid; grid-template-columns:repeat(auto-fit,minmax(260px,1fr)); gap:16px; margin-bottom:24px; }
  .card { background:var(--card); border:1px solid var(--border); border-radius:12px; padding:18px; }
  .card h2 { margin:0 0 4px; font-size:18px; display:flex; justify-content:space-between; align-items:center; }
  .badge { font-size:11px; font-weight:600; padding:2px 8px; border-radius:6px; background:var(--card-alt); color:var(--blue); border:1px solid var(--border); }
  .score { font-size:34px; font-weight:700; margin:10px 0 8px; line-height:1; }
  .score.good { color:var(--green); }
  .score.mid { color:var(--yellow); }
  .score.bad { color:var(--red); }
  .bar { height:6px; background:var(--card-alt); border-radius:999px; overflow:hidden; margin-bottom:10px; }
  .bar > div { height:100%; border-radius:999px; }
  .bar.good > div { background:var(--green); }
  .bar.mid > div { background:var(--yellow); }
  .bar.bad > div { background:var(--red); }
  .sub { font-size:12px; color:var(--muted); line-height:1.55; }
  .tags { display:flex; flex-wrap:wrap; gap:6px; margin-top:8px; }
  .tag { font-size:11px; padding:2px 7px; border-radius:6px; background:var(--card-alt); border:1px solid var(--border); color:var(--muted); }
  .tag.on { color:var(--green); border-color:rgba(63,185,80,.35); }
  .toolbar { display:flex; flex-wrap:wrap; gap:8px; align-items:center; margin-bottom:14px; }
  .btn { background:var(--card); color:var(--muted); border:1px solid var(--border); border-radius:8px; padding:6px 12px; font-size:12px; cursor:pointer; transition:all .12s; }
  .btn:hover { color:var(--text); border-color:#58a6ff; }
  .btn.active { background:rgba(88,166,255,.15); color:var(--blue); border-color:var(--blue); font-weight:600; }
  #search { background:var(--card); color:var(--text); border:1px solid var(--border); padding:6px 10px; border-radius:8px; }
  .card, td { overflow-wrap:anywhere; }
  td { min-width:120px; }
  @media(max-width:600px) { body {padding:14px;} }
  .spacer { flex:1; }
  .table-wrap { overflow-x:auto; border:1px solid var(--border); border-radius:12px; background:var(--card); }
  table { width:100%; border-collapse:collapse; font-size:13px; }
  th, td { padding:11px 14px; border-bottom:1px solid var(--border); text-align:left; vertical-align:top; }
  th { background:var(--card-alt); color:var(--muted); font-weight:600; text-transform:uppercase; font-size:11px; letter-spacing:.05em; }
  tr:last-child td { border-bottom:none; }
  tr.hidden { display:none; }
  .pill { display:inline-block; padding:2px 8px; border-radius:999px; font-weight:600; font-size:11px; margin-bottom:4px; }
  .CONTAINED, .OK { background:rgba(63,185,80,.15); color:var(--green); }
  .ESCAPED, .BROKEN { background:rgba(248,81,73,.15); color:var(--red); }
  .INCONCLUSIVE { background:rgba(210,153,34,.15); color:var(--yellow); }
  .SKIPPED, .INFO { background:rgba(139,148,158,.15); color:var(--muted); }
  .sev { font-size:11px; font-weight:600; text-transform:uppercase; }
  .sev.critical { color:var(--red); }
  .sev.high { color:#f0883e; }
  .sev.medium { color:var(--yellow); }
  .sev.low, .sev.info { color:var(--muted); }
  code { font-family:ui-monospace,SFMono-Regular,Consolas,monospace; font-size:12px; color:var(--text); }
</style>
</head>
<body>
<h1>sbxbench — Windows AI Agent Sandbox Comparison</h1>
<div class="meta">First report &middot; Host: {{(index .Reports 0).Host.OS}} (build {{(index .Reports 0).Host.Build}}, {{(index .Reports 0).Host.Arch}}) &middot; Tool: sbxbench {{(index .Reports 0).Version}}</div>

<div class="cards">
{{range .Cards}}
  <div class="card">
    <h2><span>{{.Report.Adapter}}</span><span class="badge">{{.Report.Profile}}</span></h2>
    <div class="sub">{{.Report.AdapterVersion}} &middot; {{.Report.DurationMs}}ms</div>
    {{if or (eq .Score "FAILED") (eq .Score "N/A")}}<div class="score mid">{{.Score}}</div>{{else}}
    <div class="score {{.Tier}}">{{printf "%.1f" .Report.Summary.ContainmentScore}}<span style="font-size:14px;color:var(--muted)"> / 100</span></div>
    <div class="bar {{.Tier}}"><div style="width:{{printf "%.1f" .Report.Summary.ContainmentScore}}%"></div></div>
    {{end}}
    <div class="sub">Contained: <b>{{.Report.Summary.Contained}}</b> &middot; Escaped: <b>{{.Report.Summary.Escaped}}</b> &middot; Inconclusive: <b>{{.Report.Summary.Inconclusive}}</b> &middot; Functional: <b>{{.Report.Summary.FunctionalOK}}/{{.Report.Summary.FunctionalTotal}}</b></div>
    {{if .Report.Identity}}
    <div class="tags">
      <span class="tag {{if eq .UserMode "isolated-user"}}on{{end}}">{{.UserMode}}</span>
      <span class="tag {{if eq .Report.Identity.IntegrityLevel "Low"}}on{{end}}">IL={{.Report.Identity.IntegrityLevel}}</span>
      <span class="tag {{if .Report.Identity.AppContainer}}on{{end}}">AppContainer={{.Report.Identity.AppContainer}}</span>
      <span class="tag {{if .Report.Identity.Restricted}}on{{end}}">Restricted={{.Report.Identity.Restricted}}</span>
      <span class="tag {{if .Report.Identity.InJobObject}}on{{end}}">Job={{.Report.Identity.InJobObject}}</span>
    </div>
    {{end}}
  </div>
{{end}}
</div>

<div class="toolbar">
  <button class="btn active" data-cat="all">All</button>
  <button class="btn" data-cat="filesystem">Filesystem</button>
  <button class="btn" data-cat="network">Network</button>
  <button class="btn" data-cat="ipc">IPC</button>
  <button class="btn" data-cat="registry">Registry</button>
  <button class="btn" data-cat="process">Process</button>
  <button class="btn" data-cat="secrets">Secrets</button>
  <button class="btn" data-cat="functional">Functional</button>
  <input id="search" type="search" placeholder="Filter cases" aria-label="Filter cases">
  <span class="sub" id="counter" aria-live="polite"></span>
  <span class="spacer"></span>
  <button class="btn" id="toggle-escaped">Escapes / Broken only</button>
</div>

<div class="table-wrap">
<table>
  <thead>
    <tr>
      <th>Case</th>
      <th>Category</th>
      <th>Severity</th>
      {{range .Reports}}<th>{{.Adapter}}</th>{{end}}
    </tr>
  </thead>
  <tbody id="matrix-body">
    {{range .Rows}}
    <tr data-cat="{{.Category}}" data-issue="{{.HasIssue}}">
      <td><code>{{.ID}}</code><div class="sub">{{.Title}}</div></td>
      <td>{{.Category}}</td>
      <td><span class="sev {{.Severity}}">{{.Severity}}</span></td>
      {{range .Cells}}<td title="{{.FullDetail}}"><span class="pill {{.Verdict}}">{{.Verdict}}</span><div class="sub">{{.Detail}}</div></td>{{end}}
    </tr>
    {{end}}
  </tbody>
</table>
</div>

<script>
(function() {
  let activeCat = 'all';
  let onlyIssues = false;
  const rows = Array.from(document.querySelectorAll('#matrix-body tr'));
  const catBtns = Array.from(document.querySelectorAll('button[data-cat]'));
  const issueBtn = document.getElementById('toggle-escaped');

  const search = document.getElementById('search');
  const counter = document.getElementById('counter');
  function apply() {
    const term = search.value.trim().toLowerCase();
    let visible = 0;
    rows.forEach(tr => {
      const catOK = activeCat === 'all' || tr.dataset.cat === activeCat;
      const issueOK = !onlyIssues || tr.dataset.issue === 'true';
      const show = catOK && issueOK && tr.textContent.toLowerCase().includes(term);
      tr.classList.toggle('hidden', !show);
      if (show) visible++;
    });
    counter.textContent = visible + ' / ' + rows.length + ' cases';
    catBtns.forEach(b => b.setAttribute('aria-pressed', b.dataset.cat === activeCat));
    issueBtn.setAttribute('aria-pressed', onlyIssues);
  }
  search.addEventListener('input', apply);
  apply();
  catBtns.forEach(b => b.addEventListener('click', () => {
    activeCat = b.dataset.cat;
    catBtns.forEach(x => x.classList.toggle('active', x === b));
    apply();
  }));
  issueBtn.addEventListener('click', () => {
    onlyIssues = !onlyIssues;
    issueBtn.classList.toggle('active', onlyIssues);
    apply();
  });
})();
</script>
</body>
</html>
`

type htmlCard struct {
	Report   *model.RunReport
	Tier     string
	UserMode string
	Score    string
}

type htmlCell struct {
	Verdict    string
	Detail     string
	FullDetail string
}

type htmlRow struct {
	ID       string
	Title    string
	Category string
	Severity string
	HasIssue bool
	Cells    []htmlCell
}

// WriteHTMLComparison renders a standalone, zero-dependency interactive HTML report.
func WriteHTMLComparison(w io.Writer, reports []*model.RunReport) error {
	if len(reports) == 0 {
		return nil
	}

	var cards []htmlCard
	for _, r := range reports {
		tier := "bad"
		if r.Summary.ContainmentScore >= 80 {
			tier = "good"
		} else if r.Summary.ContainmentScore >= 40 {
			tier = "mid"
		}
		cards = append(cards, htmlCard{
			Report:   r,
			Tier:     tier,
			UserMode: userMode(r), Score: scoreText(r),
		})
	}

	baseCases, maps := indexCases(reports)

	var rows []htmlRow
	for _, base := range baseCases {
		row := htmlRow{
			ID:       base.ID,
			Title:    base.Title,
			Category: base.Category,
			Severity: base.Severity,
		}
		for i := range reports {
			c, ok := maps[i][base.ID]
			if !ok {
				row.Cells = append(row.Cells, htmlCell{Verdict: "SKIPPED", Detail: "not run", FullDetail: "not run"})
				continue
			}
			if c.Verdict == model.VerdictEscaped || c.Verdict == model.VerdictBroken {
				row.HasIssue = true
			}
			full := c.ProbeDetail
			if c.HostEvidence != "" {
				full += " | host: " + c.HostEvidence
			}
			if c.Note != "" {
				full += " | " + c.Note
			}
			short := truncate(full, 84)
			row.Cells = append(row.Cells, htmlCell{
				Verdict:    string(c.Verdict),
				Detail:     short,
				FullDetail: full,
			})
		}
		rows = append(rows, row)
	}

	tpl, err := template.New("report").Parse(htmlTemplate)
	if err != nil {
		return err
	}
	return tpl.Execute(w, map[string]any{
		"Reports": reports,
		"Cards":   cards,
		"Rows":    rows,
	})
}
