// SelectReferences: choose up to N reference URLs worth fetching.
// Prefers domains matching the vendor, then GitHub advisories and commits.
// Skips denied hosts (aggregators, social links) via an explicit denylist.

package fetch
