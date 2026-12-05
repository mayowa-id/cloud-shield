package shared

import "time"

const AssessmentTTL = 5 * time.Minute

type TenantID string
type ServiceID string
type DeploymentID string
type Decision string
type Severity string
type Confidence string
type RuleID string
type Scope string
type Protocol string
type WorkloadKind string
type ServicePurpose string
type ServiceIndicator string
type TargetClass string
type EventResult string

const (
	Allow  Decision = "ALLOW"
	Review Decision = "REVIEW"
	Deny   Decision = "DENY"

	Low      Severity = "LOW"
	Medium   Severity = "MEDIUM"
	High     Severity = "HIGH"
	Critical Severity = "CRITICAL"

	Probable  Confidence = "MEDIUM"
	Confirmed Confidence = "HIGH"

	Assess      Scope = "assess"
	Read        Scope = "read"
	Ingest      Scope = "ingest"
	Operate     Scope = "operate"
	PolicyAdmin Scope = "policy_admin"
	PolicyAudit Scope = "policy_audit"
	Monitor     Scope = "monitor"

	TCP                      Protocol         = "tcp"
	UDP                      Protocol         = "udp"
	Container                WorkloadKind     = "container"
	WebAPI                   ServicePurpose   = "web-api"
	Worker                   ServicePurpose   = "worker"
	VPN                      ServicePurpose   = "vpn"
	Proxy                    ServicePurpose   = "proxy"
	OtherPurpose             ServicePurpose   = "other"
	VPNServer                ServiceIndicator = "vpn-server"
	ProxyRelay               ServiceIndicator = "proxy-relay"
	ProtectedPlatformService TargetClass      = "protected-platform-service"
	Denied                   EventResult      = "denied"
)

type Resource struct {
	Tenant     TenantID     `json:"tenant_id"`
	Service    ServiceID    `json:"service_id"`
	Deployment DeploymentID `json:"deployment_id"`
}

type Principal struct {
	ID     string   `json:"id"`
	Token  string   `json:"token"`
	Tenant TenantID `json:"tenant_id"`
	Source string   `json:"source_id"`
	Scopes []Scope  `json:"scopes"`
}

type Port struct {
	Protocol Protocol `json:"protocol"`
	Number   uint16   `json:"port"`
}

type Workload struct {
	Kind              WorkloadKind       `json:"kind"`
	Privileged        *bool              `json:"privileged"`
	HostNetwork       *bool              `json:"host_network"`
	HostPID           *bool              `json:"host_pid"`
	HostIPC           *bool              `json:"host_ipc"`
	Capabilities      []string           `json:"capabilities_added"`
	HostMounts        []string           `json:"host_mounts"`
	Ports             []Port             `json:"ports"`
	Purpose           ServicePurpose     `json:"declared_purpose"`
	ServiceIndicators []ServiceIndicator `json:"service_indicators,omitempty"`
}

type AssessmentInput struct {
	Resource
	Source          string   `json:"source"`
	ImageDigest     string   `json:"image_digest"`
	Workload        Workload `json:"workload"`
	MetadataVersion string   `json:"metadata_version"`
}

type Evidence struct {
	Field    string `json:"field"`
	Observed string `json:"observed"`
}

type Finding struct {
	Rule        RuleID     `json:"rule_id"`
	Severity    Severity   `json:"severity"`
	Confidence  Confidence `json:"confidence"`
	Reason      string     `json:"reason"`
	Evidence    Evidence   `json:"evidence"`
	Remediation string     `json:"remediation"`
}

type Assessment struct {
	ID string `json:"assessment_id"`
	Resource
	Decision      Decision  `json:"decision"`
	Risk          Severity  `json:"risk_level"`
	PolicyVersion string    `json:"policy_version"`
	ConfigHash    string    `json:"evaluated_config_hash"`
	Findings      []Finding `json:"findings"`
	Reason        string    `json:"reason"`
	EvaluatedAt   time.Time `json:"evaluated_at"`
	ExpiresAt     time.Time `json:"expires_at"`
}

type AdmissionOutcome string

const (
	AdmissionStarted  AdmissionOutcome = "STARTED"
	AdmissionHeld     AdmissionOutcome = "HELD"
	AdmissionBlocked  AdmissionOutcome = "BLOCKED"
	AdmissionFailed   AdmissionOutcome = "FAILED"
	AdmissionObserved AdmissionOutcome = "OBSERVED"
)

type AdmissionResult struct {
	Outcome    AdmissionOutcome `json:"outcome"`
	Assessment *Assessment      `json:"assessment,omitempty"`
}

type EventType string

const UnauthorizedNetworkAccess EventType = "unauthorized_network_access"

type EventAttributes struct {
	TargetClass TargetClass `json:"target_class"`
	Result      EventResult `json:"result"`
}

type RuntimeEvent struct {
	Resource
	ID         string          `json:"event_id"`
	Source     string          `json:"source_id"`
	OccurredAt time.Time       `json:"occurred_at"`
	Type       EventType       `json:"event_type"`
	Attributes EventAttributes `json:"attributes"`
}

type EventReceipt struct {
	ID        string `json:"event_id"`
	AlertID   string `json:"alert_id"`
	Duplicate bool   `json:"duplicate"`
}

type AlertStatus string

const (
	Open         AlertStatus = "OPEN"
	Acknowledged AlertStatus = "ACKNOWLEDGED"
	Resolved     AlertStatus = "RESOLVED"
)

type Alert struct {
	ID        string      `json:"id"`
	Tenant    TenantID    `json:"tenant_id"`
	Service   ServiceID   `json:"service_id"`
	Rule      RuleID      `json:"rule_id"`
	Severity  Severity    `json:"severity"`
	Coverage  string      `json:"coverage"`
	Status    AlertStatus `json:"status"`
	FirstSeen time.Time   `json:"first_seen_at"`
	LastSeen  time.Time   `json:"last_seen_at"`
	Count     int64       `json:"occurrence_count"`
	Version   int64       `json:"version"`
}

type AuditEntry struct {
	Actor      string    `json:"actor_id"`
	Action     string    `json:"action"`
	ResourceID string    `json:"resource_id"`
	Reason     string    `json:"reason,omitempty"`
	CreatedAt  time.Time `json:"created_at"`
}

type ActionType string
type ExecutionStatus string

const (
	Quarantine ActionType      = "QUARANTINE"
	Simulated  ExecutionStatus = "SIMULATED"
)

type SimulationRequest struct {
	Action ActionType `json:"action"`
	Reason string     `json:"reason"`
}

type SimulationResult struct {
	AlertID string          `json:"alert_id"`
	Action  ActionType      `json:"action"`
	Status  ExecutionStatus `json:"status"`
}

type PolicyCandidate struct {
	Version                string   `json:"version"`
	ProhibitedCapabilities []string `json:"prohibited_capabilities"`
}

type PolicySimulationRequest struct {
	Input     AssessmentInput `json:"input"`
	Candidate PolicyCandidate `json:"candidate"`
}

type PolicyEvaluation struct {
	Decision Decision  `json:"decision"`
	Risk     Severity  `json:"risk_level"`
	Version  string    `json:"policy_version"`
	Checksum string    `json:"policy_checksum"`
	Findings []Finding `json:"findings"`
	Reason   string    `json:"reason"`
}

type PolicyComparison struct {
	ConfigHash string           `json:"evaluated_config_hash"`
	Active     PolicyEvaluation `json:"active"`
	Candidate  PolicyEvaluation `json:"candidate"`
}

type PolicyActivation struct {
	ID          int64     `json:"id"`
	Version     string    `json:"policy_version"`
	Checksum    string    `json:"policy_checksum"`
	Build       string    `json:"build"`
	ActivatedAt time.Time `json:"activated_at"`
}

type Cursor struct {
	Time time.Time `json:"time"`
	ID   string    `json:"id"`
}
