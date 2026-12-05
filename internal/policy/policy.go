package policy

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/mayowa-id/cloud-shield/internal/shared"
)

var (
	identifier    = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}$`)
	version       = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}$`)
	capabilityID  = regexp.MustCompile(`^[A-Z][A-Z0-9_]{0,63}$`)
	digest        = regexp.MustCompile(`^sha256:[a-f0-9]{64}$`)
	ErrIncomplete = errors.New("required effective metadata unavailable")
)

func ValidID[T ~string](value T) bool {
	return identifier.MatchString(string(value))
}

func Hash(data []byte) string {
	return fmt.Sprintf("sha256:%x", sha256.Sum256(data))
}

type Bundle struct {
	Version                string   `json:"version"`
	ProhibitedCapabilities []string `json:"prohibited_capabilities"`
	Checksum               string   `json:"-"`
}

func Load(data []byte) (Bundle, error) {
	var bundle Bundle
	if err := json.Unmarshal(data, &bundle); err != nil {
		return bundle, err
	}
	if !version.MatchString(bundle.Version) || len(bundle.ProhibitedCapabilities) == 0 || len(bundle.ProhibitedCapabilities) > 64 {
		return bundle, errors.New("invalid policy bundle")
	}
	for _, capability := range bundle.ProhibitedCapabilities {
		if !capabilityID.MatchString(capability) {
			return bundle, errors.New("invalid policy capability")
		}
	}
	bundle.Checksum = Hash(data)
	return bundle, nil
}

func Normalize(input *shared.AssessmentInput) (string, error) {
	w := &input.Workload
	if !ValidID(input.Tenant) || !ValidID(input.Service) || !ValidID(input.Deployment) ||
		!ValidID(input.Source) || input.MetadataVersion != "1" || w.Kind != shared.Container {
		return "", errors.New("invalid workload identity or schema")
	}
	if input.ImageDigest == "" || w.Privileged == nil || w.HostNetwork == nil ||
		w.HostPID == nil || w.HostIPC == nil || w.Capabilities == nil || w.HostMounts == nil || w.Ports == nil {
		return "", ErrIncomplete
	}
	if !digest.MatchString(input.ImageDigest) {
		return "", errors.New("invalid image digest")
	}
	switch w.Purpose {
	case "", shared.WebAPI, shared.Worker, shared.VPN, shared.Proxy, shared.OtherPurpose:
	default:
		return "", errors.New("invalid declared purpose")
	}
	for _, capability := range w.Capabilities {
		if !ValidID(capability) || capability != strings.ToUpper(capability) {
			return "", errors.New("invalid capability")
		}
	}
	for _, mount := range w.HostMounts {
		if !strings.HasPrefix(mount, "/") || len(mount) > 512 || strings.ContainsAny(mount, "\x00\r\n") {
			return "", errors.New("invalid host mount")
		}
	}
	for _, indicator := range w.ServiceIndicators {
		if indicator != shared.VPNServer && indicator != shared.ProxyRelay {
			return "", errors.New("invalid service indicator")
		}
	}
	for _, port := range w.Ports {
		if port.Number == 0 || (port.Protocol != shared.TCP && port.Protocol != shared.UDP) {
			return "", errors.New("invalid port")
		}
	}
	slices.Sort(w.Capabilities)
	w.Capabilities = slices.Compact(w.Capabilities)
	slices.Sort(w.HostMounts)
	w.HostMounts = slices.Compact(w.HostMounts)
	slices.Sort(w.ServiceIndicators)
	w.ServiceIndicators = slices.Compact(w.ServiceIndicators)
	slices.SortFunc(w.Ports, func(a, b shared.Port) int {
		if a.Protocol != b.Protocol {
			return strings.Compare(string(a.Protocol), string(b.Protocol))
		}
		return int(a.Number) - int(b.Number)
	})
	w.Ports = slices.Compact(w.Ports)
	data, err := json.Marshal(input)
	return Hash(data), err
}

func (b Bundle) Evaluate(input shared.AssessmentInput, hash string) shared.Assessment {
	result := shared.Assessment{
		Resource: input.Resource, Decision: shared.Allow, Risk: shared.Low,
		PolicyVersion: b.Version, ConfigHash: hash, Findings: []shared.Finding{},
		Reason: "No configured violations identified in the supplied effective metadata",
	}
	w := input.Workload
	deny := func(rule shared.RuleID, field, observed, reason, remediation string) {
		result.Findings = append(result.Findings, shared.Finding{
			Rule: rule, Severity: shared.Critical, Confidence: shared.Confirmed,
			Reason: reason, Evidence: shared.Evidence{Field: field, Observed: observed}, Remediation: remediation,
		})
		result.Decision, result.Risk = shared.Deny, shared.Critical
		result.Reason = "Effective configuration violates a hard restriction"
	}
	if *w.Privileged {
		deny("SEC-001", "workload.privileged", "true", "Privileged container", "Disable privileged mode")
	}
	if len(w.HostMounts) > 0 {
		deny("SEC-002", "workload.host_mounts", "present", "Host mount declared", "Remove the host mount")
	}
	if *w.HostNetwork || *w.HostPID || *w.HostIPC {
		deny("SEC-003", "workload.host_namespaces", "shared", "Host namespace sharing enabled", "Use isolated namespaces")
	}
	for _, capability := range w.Capabilities {
		if slices.Contains(b.ProhibitedCapabilities, capability) {
			deny("SEC-004", "workload.capabilities_added", capability, "Prohibited capability", "Drop the capability")
		}
	}
	for _, mount := range w.HostMounts {
		switch mount {
		case "/var/run/docker.sock", "/run/docker.sock", "/run/containerd/containerd.sock", "/var/run/containerd/containerd.sock":
			deny("SEC-005", "workload.host_mounts", "runtime_socket", "Runtime socket exposed", "Remove access to the runtime socket")
		}
	}
	if w.Purpose == shared.VPN || w.Purpose == shared.Proxy || len(w.ServiceIndicators) > 0 {
		result.Findings = append(result.Findings, reviewFinding("POL-001", "workload.service_indicators", "present", "VPN or relay indicator"))
		for _, port := range w.Ports {
			if port.Number == 1194 || port.Number == 51820 {
				result.Findings = append(result.Findings, reviewFinding("POL-002", "workload.ports", "associated port", "Port corroborates a separate service indicator"))
				break
			}
		}
		if result.Decision == shared.Allow {
			result.Decision, result.Risk = shared.Review, shared.Medium
			result.Reason = "Service indicators require operator review"
		}
	}
	return result
}

func reviewFinding(rule shared.RuleID, field, observed, reason string) shared.Finding {
	return shared.Finding{
		Rule: rule, Severity: shared.Medium, Confidence: shared.Probable, Reason: reason,
		Evidence: shared.Evidence{Field: field, Observed: observed}, Remediation: "Confirm service purpose and policy eligibility",
	}
}
