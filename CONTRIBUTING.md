# Contributing to Network Diagnostics Toolkit

First off, thank you for checking out this project! This toolkit is built to present enterprise-ready, modular, and professional-grade software development practices suitable for software engineering portfolios.

We welcome contributions of all sizes. Here is a guide on how you can contribute:

## 📜 Code of Conduct
Please maintain a respectful, professional, and humble environment. We pair program to build robust software.

## 🛠️ Development Guidelines
1. **Type Hints**: All new functions, parameters, and return types must contain strict Python typing annotations.
2. **Docstrings**: Adhere to standard Python/Google-style docstrings describing function behavior, parameters, and exceptions.
3. **PEP-8 Compliance**: Keep code formatting clean and readable. Use standard linters (e.g. `flake8` or `black`) before committing changes.
4. **No Raw Sockets with Root Requirements**: When writing core utilities, ensure they are cross-platform and **do not** require administrator/sudo access unless there is a well-tested, clean fallback.

## 🧪 Testing Guidelines
All new features require corresponding test modules under the `tests/` directory.
Ensure all tests are mock-based to verify core logic without executing real outbound network traffic.

Run the test suite using:
```bash
python -m pytest
```

Ensure all tests pass before proposing updates.

## 📬 Proposing Enhancements
* Fork the repository.
* Create a feature branch (`git checkout -b feature/amazing-module`).
* Commit your changes with clear, structured commit messages.
* Push your branch to GitHub and open a Pull Request.
