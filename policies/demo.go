package policies

import (
	_ "embed"

	"github.com/mayowa-id/cloud-shield/internal/policy"
)

//go:embed demo-v1.json
var demoBundle []byte

func Demo() (policy.Bundle, error) {
	return policy.Load(demoBundle)
}
