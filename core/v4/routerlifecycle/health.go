package routerlifecycle

import "time"

// ResourceBudget caps router RAM and flash consumption to protect stability.
type ResourceBudget struct {
	MaxRAMBytes     uint64 `json:"max_ram_bytes"`
	MaxStorageBytes uint64 `json:"max_storage_bytes"`
}

// HealthReport distinguishes process liveness from full operational readiness.
type HealthReport struct {
	DeviceID              string    `json:"device_id"`
	ProcessAlive          bool      `json:"process_alive"`
	AgentOperational      bool      `json:"agent_operational"`
	BackendConnected      bool      `json:"backend_connected"`
	NetworkingOperational bool      `json:"networking_operational"`
	MemoryUsedBytes       uint64    `json:"memory_used_bytes"`
	CPUPercent            float64   `json:"cpu_percent"`
	StorageUsedBytes      uint64    `json:"storage_used_bytes"`
	ConnectivityStatus    string    `json:"connectivity_status,omitempty"`
	BackendStatus         string    `json:"backend_status,omitempty"`
	Errors                []string  `json:"errors,omitempty"`
	RestartCount          int       `json:"restart_count,omitempty"`
	GracefulShutdown      bool      `json:"graceful_shutdown,omitempty"`
	ReportedAt            time.Time `json:"reported_at"`
}

// HealthAssessment summarizes whether all operational and resource gates pass.
type HealthAssessment struct {
	Healthy              bool     `json:"healthy"`
	SummaryState         string   `json:"summary_state"`
	WithinResourceBudget bool     `json:"within_resource_budget"`
	Issues               []string `json:"issues,omitempty"`
}

// EvaluateHealth verifies all four non-interchangeable health signals and resource limits.
func EvaluateHealth(r HealthReport, budget ResourceBudget) HealthAssessment {
	out := HealthAssessment{WithinResourceBudget: true}
	if budget.MaxRAMBytes > 0 && r.MemoryUsedBytes > budget.MaxRAMBytes {
		out.WithinResourceBudget = false
		out.Issues = append(out.Issues, "memory_budget_exceeded")
	}
	if budget.MaxStorageBytes > 0 && r.StorageUsedBytes > budget.MaxStorageBytes {
		out.WithinResourceBudget = false
		out.Issues = append(out.Issues, "storage_budget_exceeded")
	}
	if !r.ProcessAlive {
		out.SummaryState = "DOWN"
		out.Issues = append(out.Issues, "process_not_alive")
		return out
	}
	if !r.AgentOperational {
		out.Issues = append(out.Issues, "agent_not_operational")
	}
	if !r.BackendConnected {
		out.Issues = append(out.Issues, "backend_disconnected")
	}
	if !r.NetworkingOperational {
		out.Issues = append(out.Issues, "networking_capabilities_unverified")
	}
	if len(out.Issues) == 0 {
		out.Healthy = true
		out.SummaryState = "HEALTHY"
		return out
	}
	if !r.AgentOperational && !r.BackendConnected && !r.NetworkingOperational {
		out.SummaryState = "PROCESS_ONLY_UNHEALTHY"
		return out
	}
	out.SummaryState = "DEGRADED"
	return out
}
