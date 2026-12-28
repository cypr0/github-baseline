# Security policy

Please do not report vulnerabilities in public issues.

Use [private vulnerability reporting](https://github.com/cypr0/github-baseline/security/advisories/new)
instead. I aim to acknowledge a report within a week. This is a personal project, so there is no
bounty and no service level. Only the current `main` branch is maintained.

github-baseline only reads from the GitHub API, but it handles a token that can read repository
settings. These reports are the most welcome:

- a way to leak or misuse the token
- output that reveals more than it should
- a check that passes although it should fail
