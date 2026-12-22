# Agent instructions

## Graphify

[Graphify](https://github.com/Graphify-Labs/graphify) gives coding agents a knowledge graph of this repository's code to query. These rules apply to every task in this repository.

- At the start of every repository task, use Graphify to query the codebase for relevant files, symbols, and dependencies before running broad searches or making edits. Verify relevant findings in the source files.
- At the end of every repository task, including read-only tasks, run `graphify update .` from the repository root before sending your final response.
- If the graph is missing, build it before proceeding. If a query or update fails, report the error and whether the graph is current.

Run these from the repository root:

| When | Command |
| :- | :- |
| `graphify` is not installed | `uv tool install graphifyy==0.9.132` (the package name has a double y) |
| `graphify-out/graph.json` is missing | `graphify extract . --code-only` |
| Finding what a task touches | `graphify query "<question>"` |
| Looking up one symbol or file | `graphify def NAME`, `graphify callers NAME`, `graphify callees NAME`, `graphify importers FILE`, `graphify outline FILE` |
| Tracing how two things connect | `graphify path "A" "B"` |
| Checking whether the graph is current | `graphify update .`; it is current if this prints "Rebuilt" or "No code-graph topology changes detected" |

- `graphify-out/` is not committed, so a fresh clone has no graph. Building one takes a few seconds and needs no API key.
- The commit named in `graphify-out/GRAPH_REPORT.md` can be older than `HEAD` in a current graph, because an update that finds no code changes leaves the report as it was.
- The graph covers code only. Read Markdown files and images directly.
- Put the first rule in the prompt of any subagent that explores the code.
