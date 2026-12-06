# Contributing

Contributions are welcome, and they are greatly appreciated! Every little bit helps, and credit will always be given.

You can contribute in many ways:

## Types of Contributions

### Report Bugs

Report bugs at https://github.com/guillp/jwskate/issues.

If you are reporting a bug, please include:

- Your operating system name and version.
- Any details about your local setup that might be helpful in troubleshooting.
- Detailed steps to reproduce the bug.

### Fix Bugs

Look through the GitHub issues for bugs. Anything tagged with "bug" and "help wanted" is open to whoever wants to
implement it.

### Implement Features

Look through the GitHub issues for features. Anything tagged with "enhancement" and "help wanted" is open to whoever
wants to implement it.

### Write Documentation

JsonWebSkate could always use more documentation, whether as part of the official JsonWebSkate docs, in docstrings, or
even on the web in blog posts, articles, and such.

### Submit Feedback

The best way to send feedback is to file an issue at https://github.com/guillp/jwskate/issues.

If you are proposing a feature:

- Explain in detail how it would work.
- Keep the scope as narrow as possible, to make it easier to implement.
- Remember that this is a volunteer-driven project, and that contributions are welcome :)

## Get Started!

Ready to contribute? Here's how to set up `jwskate` for local development.

1. Fork the `jwskate` repo on GitHub.
2. Clone your fork locally

```
    $ git clone git@github.com:your_name_here/jwskate.git
```

3. Ensure [hatch](https://hatch.pypa.io/) is installed.
4. Install dependencies and start your virtualenv:

```
    $ hatch env create
```

5. Create a branch for local development:

```
    $ git checkout -b name-of-your-bugfix-or-feature
```

Now you can make your changes locally.

6. When you're done making changes, check that your changes pass the tests:

```
    $ hatch run test:test
```

7. Commit your changes and push your branch to GitHub:

```
    $ git add .
    $ git commit -m "Your detailed description of your changes."
    $ git push origin name-of-your-bugfix-or-feature
```

8. Submit a pull request through the GitHub website.

## Pull Request Guidelines

Before you submit a pull request, check that it meets these guidelines:

1. The pull request should include tests.
2. If the pull request adds functionality, the docs should be updated. Put your new functionality into a function with a
   docstring, and add the feature to the list in README.md.
3. The pull request should work for Python 3.10+ and for PyPy. Check
   https://github.com/guillp/jwskate/actions and make sure that the tests pass for all supported Python versions.

## Making a Release

Releases are fully automated with [python-semantic-release](https://github.com/python-semantic-release/python-semantic-release),
configured in `pyproject.toml` under `[tool.semantic_release]`. Use
[conventional commit](https://www.conventionalcommits.org/) messages (`feat:`, `fix:`, `chore:`, etc.) so the tool
can determine the correct version bump.

1. Merge your changes into `main` with conventional commit messages. The
   [semantic release workflow](https://github.com/guillp/jwskate/actions/workflows/semantic-release.yml) runs
   automatically on every push to `main`.
2. When there are releasable commits, the workflow bumps the version in `pyproject.toml`, updates `HISTORY.md`, updates
   `AUTHORS.md`, commits everything to `main`, and pushes a `vX.Y.Z` tag. (It can also be triggered manually from the
   Actions tab via "Run workflow".)
3. Pushing the tag triggers the [release & publish workflow](https://github.com/guillp/jwskate/actions/workflows/release.yml),
   which verifies that the tag matches the package version, runs the test suite, creates the GitHub release (with the
   wheel and source tarball attached) and publishes the package on PyPI using trusted publishing.
