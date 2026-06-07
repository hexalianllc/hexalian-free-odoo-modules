# Contributing

Thanks for your interest in contributing to Hexalian Free Odoo Modules.

## Issues

Report bugs or request features via [GitHub Issues](https://github.com/hexalian/hexalian-free-odoo-modules/issues).

When reporting a bug, include:

- Odoo version (17.0, 18.0, etc.)
- Module name and version
- Steps to reproduce
- Expected vs actual behavior
- Relevant logs or screenshots

## Pull Requests

1. Fork the repository
2. Create a feature branch: `git checkout -b feature/my-change`
3. Make your changes
4. Run existing tests if available: `odoo -d <db> --test-tags <module>`
5. Submit a PR against the `main` branch

### Guidelines

- Follow Odoo coding conventions (PEP8, Odoo API style)
- Keep changes focused — one feature/fix per PR
- Add or update tests when applicable
- Update the CHANGELOG.md for the affected module
- Ensure the module still installs cleanly on a fresh Odoo 17 database

## License

By contributing, you agree that your contributions will be licensed under LGPL-3.
