// NewClient: franz-go client from config, with TLS and SASL when the env provides them.
// Manual offset commits and a rebalance callback are configured here.
// The only place that knows broker settings.

package kafka
