// Package config is the only place that reads the environment.
// It turns env vars into typed, validated settings for the worker and the API and fails fast at startup.
// Other packages receive plain structs and never call os.Getenv.
package config
