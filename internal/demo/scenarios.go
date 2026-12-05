package demo

import (
	"errors"

	"github.com/mayowa-id/cloud-shield/internal/shared"
)

var ErrUnknownScenario = errors.New("unknown fixture scenario")

func ApplyScenario(input *shared.AssessmentInput, scenario string) error {
	switch scenario {
	case "safe":
	case "privileged":
		privileged := true
		input.Workload.Privileged = &privileged
	case "vpn":
		input.Workload.Purpose = shared.VPN
		input.Workload.Ports = append(input.Workload.Ports, shared.Port{Protocol: shared.UDP, Number: 1194})
	case "port-only":
		input.Workload.Ports = append(input.Workload.Ports, shared.Port{Protocol: shared.UDP, Number: 1194})
	default:
		return ErrUnknownScenario
	}
	return nil
}
