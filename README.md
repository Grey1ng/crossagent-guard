# CrossAgent Guard

> Security scanner for multi-agent workspaces. It guards the space *between* agents.

When several AI agents share one repository — instruction files (`AGENTS.md`),
shared memory, handoff notes, skills, and MCP configs — every file one agent
writes becomes input another agent trusts. CrossAgent Guard statically scans
that shared workspace for poisoned instructions, secrets leaked into shared
memory, permission escalation, dangerous commands, and exfiltration channels,
before the next agent reads them.

**Status:** private development, v0.1 in progress. Not yet released.

## Why

Single-skill and MCP scanners already exist. CrossAgent Guard focuses on the
surface they miss: the *collaboration layer* — memory files, handoffs, and
instruction files that multiple agents read and write.

## Planned usage

```bash
pip install crossagent-guard
crossguard scan ./my-agent-workspace
```

Static analysis only. CrossAgent Guard never executes scanned code and never
touches the network during a scan. Secrets found in reports are redacted.

## License

MIT (planned for public release)
