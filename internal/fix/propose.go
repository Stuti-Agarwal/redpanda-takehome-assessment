// Optional phase. Propose: given a manifest and a non-breaking bump, return a unified diff changing exactly one version line.
// bumpLine handles package.json and requirements.txt; lockfiles are out of scope.
// shortcut: manifest only; hand off to Renovate or Dependabot for real lockfile updates.

package fix
