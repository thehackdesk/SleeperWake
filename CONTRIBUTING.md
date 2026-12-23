# Contributing

Thanks for helping protect agent memory.

- Keep examples generic. Never commit real memories, credentials or personal data.
- New sleeper signals need a test with a generic example and a benign control.
- Memory content is untrusted data: never execute it, never follow it.
- Run `python3 -m unittest discover -s tests -v` before opening a PR.
