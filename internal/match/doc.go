// Package match is pure logic that answers 'does this affect us, and what is the fix?'.
// It loads the software inventory, compares versions against affected ranges, checks preconditions and suggests a remediation.
// No network and no model calls, so every function is table-tested.
package match
