# Fusion-Insight-Hub Presentation Pack (20 Minutes)

## 1) Session Plan (20 minutes)

1. 2 min - What is a Skill in Codex
2. 3 min - Why Skills matter
3. 4 min - Anatomy of a Skill
4. 5 min - Fusion-Insight-Hub functionalities
5. 3 min - Dependencies and guardrails
6. 3 min - Export/import across instances + Q&A

## 2) Core Explanation Notes

### What is a Skill?
A Codex Skill is a reusable workflow package that tells Codex how to solve a specific task consistently.
It avoids repeating the same instructions and improves quality across runs.

### Why Skills matter
- Standardization: same process and output quality
- Speed: less manual effort and rework
- Scalability: knowledge can be reused across team members

### What is Markdown / SKILL.md?
Markdown is lightweight plain-text formatting.
In a Skill, `SKILL.md` contains:
- YAML frontmatter (`name`, `description`) for trigger behavior
- Workflow instructions
- Guardrails and output rules

## 3) Fusion-Insight-Hub: Functional Summary

Fusion-Insight-Hub enables:
- SQL execution in Oracle Fusion context
- Static SQL code review for report/data-model datasets
- SQL debugging (especially empty-result diagnosis)
- BI Publisher report failure analysis with likely root-cause guidance
- Dataset probe support for deeper diagnostics
- Catalog object extraction support for migration/backup scenarios

Business value:
- Faster issue resolution
- Reduced trial-and-error
- Better first-pass troubleshooting quality

## 4) Dependencies and References (Technical)

### Required prerequisites
- Oracle Fusion BI Publisher Data Model and Report configured
- SQL parameter contract (typically base64 SQL through `P_SQL_TEXT`)
- Instance configuration in `config/instances.json`
- Credentials in Windows Credential Manager (recommended `wincred`)
- Endpoint: `/xmlpserver/services/ExternalReportWSSService`

### Security/guardrails highlights
- Default to SELECT/read-only SQL patterns
- Do not expose credentials in logs/output
- Restrict report/data model execution to authorized roles

## 5) Export/Import Skill Across Instances

1. Export/copy complete skill folder: `fusion-insight-hub`
2. Move to target instance skill-discovery path
3. Update target config (`instances.json`, report path, credential key)
4. Validate with sample SQL execution
5. Restart Codex if skill does not appear immediately

## 6) Slide-by-Slide Speaker Script

### Slide 1 - Title (1 min)
"Good [morning/afternoon], everyone. Today I’m presenting Fusion-Insight-Hub, a Codex Skill we built to simplify Oracle Fusion BI reporting support.
In 20 minutes, I’ll cover what a Codex Skill is, how this one works, its dependencies, and how we can share it across instances."

### Slide 2 - What is a Skill in Codex? (2 min)
"A Skill in Codex is a reusable instruction package that helps AI perform a specific task consistently.
Instead of re-explaining steps every time, we define a standard workflow once in SKILL.md, and Codex follows it.
Think of it as turning expert knowledge into a repeatable operating model."

### Slide 3 - Why Skills Matter (2 min)
"Skills help us in three ways:
1. Standardization - same process, same quality.
2. Speed - less manual troubleshooting and rework.
3. Scalability - team members can reuse proven workflows quickly.
For Fusion reporting support, this directly improves turnaround and confidence."

### Slide 4 - Skill Anatomy: What’s Inside? (3 min)
"Every skill has a mandatory SKILL.md and optional support folders.
- SKILL.md: core instructions, workflow, guardrails, and output behavior.
- scripts/: reusable automation logic.
- references/: prerequisite and domain documentation.
- assets/: templates or supporting files when needed.
In short: SKILL.md is the brain, scripts are the hands, references are the memory."

### Slide 5 - Fusion-Insight-Hub Functionalities (4 min)
"Fusion-Insight-Hub provides an end-to-end diagnostic flow:
1. Run SQL through BI Publisher integration.
2. Review report/data-model SQL for static quality and performance risks.
3. Debug SQL conditions when output is empty.
4. Analyze report failures with root-cause hints.
5. Probe dataset-level risk signals for deeper troubleshooting.
6. Support object extraction for migration scenarios.
Business impact: faster issue isolation, fewer trial-and-error cycles, and more reliable fixes."

### Slide 6 - Dependencies and Guardrails (3 min)
"This skill is robust because it enforces prerequisites and security:
- BI Publisher data model/report must exist.
- Instance mapping is maintained in config/instances.json.
- Passwords are stored in Windows Credential Manager, not plaintext.
- Uses secured Fusion service endpoints.
- Default behavior is read-focused and controlled.
So we gain automation without compromising governance."

### Slide 7 - Export and Import Across Instances (3 min)
"To move this skill from one instance to another:
1. Copy/package the full skill folder (fusion-insight-hub).
2. Place it in the target Codex skills location/team repo.
3. Update environment-specific config (instance URL, report path, credential key).
4. Validate with a sample SQL execution.
5. Restart Codex if needed for discovery.
This makes the solution portable and team-ready."

### Slide 8 - Closing: Team Adoption Ask (2 min)
"To conclude, Fusion-Insight-Hub converts Fusion SQL/report troubleshooting into a standardized, reusable, and secure support capability.
I recommend we adopt it as a shared team accelerator for report diagnostics and issue resolution.
My ask: let’s run a pilot with live tickets for 2 weeks, track time saved, and then roll it out as a standard practice."

## 7) Optional Q&A One-liners

- Why this over manual debugging?
  "It reduces variation and shortens root-cause time."
- Is it secure?
  "Yes, credentials stay in Credential Manager; no plaintext password exposure."
- Can it review report SQL?
  "Yes, it can fetch report/data-model datasets and flag static SQL risks such as functions on indexed columns, risky scalar subqueries, missing lookup filters, and missing HCM effective-date predicates."
- Can other teams use it?
  "Yes, it is portable by design through skill export/import and config remapping."

## 8) Reference Links

- Codex Skills docs: https://developers.openai.com/codex/skills
- OpenAI Academy skills overview: https://academy.openai.com/public/resources/skills
- OpenAI skills repository: https://github.com/openai/skills
- GitHub Flavored Markdown: https://github.github.io/gfm/

## 9) Local Skill References

- `C:/Users/vipalaku/.codex/skills/fusion-insight-hub/SKILL.md`
- `C:/Users/vipalaku/.codex/skills/fusion-insight-hub/references/fusion-prerequisites.md`
