// Package onboarding implements the explicit, idempotent router onboarding
// state machine defined in docs/ROUTER_DISCOVERY.md.
package onboarding

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"aegis-core/v4/compat"
)

type State string

const (
	StateIdle                    State = "idle"
	StateLocalNetworkConfirmed   State = "local-network-confirmed"
	StateCandidateGateway        State = "candidate-gateway"
	StateIdentityEvidence        State = "identity-evidence"
	StateCompatibilityDecision   State = "compatibility-decision"
	StateOwnerReview             State = "owner-review"
	StateAuthorizedProvisioning  State = "authorized-provisioning"
	StateAgentVerification       State = "agent-verification"
	StateRegistered              State = "registered"
	StateBlocked                 State = "blocked"
)

type TransitionEvent struct {
	From      State     `json:"from"`
	To        State     `json:"to"`
	Timestamp time.Time `json:"timestamp"`
	Note      string    `json:"note,omitempty"`
}

type Session struct {
	mu              sync.Mutex
	ID              string                          `json:"id"`
	State           State                           `json:"state"`
	PreviousState   State                           `json:"previous_state,omitempty"`
	LocalInterface  *compat.LocalIPv4Interface      `json:"local_interface,omitempty"`
	Gateway         *compat.GatewayCandidate        `json:"gateway,omitempty"`
	Observations    []compat.Observation            `json:"observations,omitempty"`
	HardwareSpecs   *compat.HardwareSpecs           `json:"hardware_specs,omitempty"`
	Resolution      *compat.IdentityResolution      `json:"resolution,omitempty"`
	Assessment      *compat.CompatibilityAssessment `json:"assessment,omitempty"`
	OwnerAuthorized bool                            `json:"owner_authorized"`
	OwnerReviewNote string                          `json:"owner_review_note,omitempty"`
	ProvisioningID  string                          `json:"provisioning_id,omitempty"`
	RouterDeviceID  string                          `json:"router_device_id,omitempty"`
	BlockedReason   string                          `json:"blocked_reason,omitempty"`
	RecoveryHint    string                          `json:"recovery_hint,omitempty"`
	UpdatedAt       time.Time                       `json:"updated_at"`
	History         []TransitionEvent               `json:"history"`
}

// NewSession creates an onboarding session starting in idle.
func NewSession() (*Session, error) {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	return &Session{
		ID:        hex.EncodeToString(raw[:]),
		State:     StateIdle,
		UpdatedAt: now,
		History: []TransitionEvent{{
			From:      "",
			To:        StateIdle,
			Timestamp: now,
			Note:      "onboarding session initialized",
		}},
	}, nil
}

func (s *Session) transitionLocked(to State, note string) {
	now := time.Now().UTC()
	s.PreviousState = s.State
	s.State = to
	s.UpdatedAt = now
	s.History = append(s.History, TransitionEvent{
		From:      s.PreviousState,
		To:        to,
		Timestamp: now,
		Note:      note,
	})
}

// ConfirmLocalNetwork records the owner-selected local network interface.
func (s *Session) ConfirmLocalNetwork(iface compat.LocalIPv4Interface) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.State == StateLocalNetworkConfirmed && s.LocalInterface != nil && s.LocalInterface.Address == iface.Address && s.LocalInterface.Name == iface.Name {
		return nil
	}
	if s.State != StateIdle {
		return fmt.Errorf("onboarding: cannot confirm local network from state %s", s.State)
	}
	if !iface.Address.Is4() || strings.TrimSpace(iface.Name) == "" {
		return errors.New("onboarding: valid IPv4 local interface is required")
	}
	cp := iface
	s.LocalInterface = &cp
	s.transitionLocked(StateLocalNetworkConfirmed, "confirmed local network "+iface.Name)
	return nil
}

// SelectCandidateGateway binds the discovered default gateway candidate.
func (s *Session) SelectCandidateGateway(gw compat.GatewayCandidate) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.State == StateCandidateGateway && s.Gateway != nil && s.Gateway.GatewayAddr == gw.GatewayAddr {
		return nil
	}
	if s.State != StateLocalNetworkConfirmed {
		return fmt.Errorf("onboarding: cannot select gateway from state %s", s.State)
	}
	if !gw.GatewayAddr.Is4() {
		return errors.New("onboarding: valid IPv4 gateway address required")
	}
	cp := gw
	s.Gateway = &cp
	s.transitionLocked(StateCandidateGateway, "candidate gateway "+gw.GatewayAddr.String())
	return nil
}

// RecordIdentityEvidence aggregates adapter observations and optional hardware specs.
func (s *Session) RecordIdentityEvidence(observations []compat.Observation, specs *compat.HardwareSpecs) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.State != StateCandidateGateway && s.State != StateIdentityEvidence {
		return fmt.Errorf("onboarding: cannot record identity evidence from state %s", s.State)
	}
	combined := append(append([]compat.Observation(nil), s.Observations...), observations...)
	res, err := compat.ResolveIdentity(combined)
	if err != nil {
		s.BlockLocked("invalid identity observations: "+err.Error(), "Re-run router discovery using read-only adapters.")
		return err
	}
	s.Observations = combined
	s.Resolution = &res
	if specs != nil {
		cp := *specs
		s.HardwareSpecs = &cp
	}
	if s.State != StateIdentityEvidence {
		s.transitionLocked(StateIdentityEvidence, fmt.Sprintf("recorded %d observations", len(combined)))
	}
	return nil
}

// EvaluateCompatibility runs the exact registry assessment and blocks if the
// router cannot be verified for owner setup review.
func (s *Session) EvaluateCompatibility(registry compat.Registry) (compat.CompatibilityAssessment, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.State == StateCompatibilityDecision && s.Assessment != nil {
		return *s.Assessment, nil
	}
	if s.State != StateIdentityEvidence || s.Resolution == nil {
		return compat.CompatibilityAssessment{}, fmt.Errorf("onboarding: cannot evaluate compatibility from state %s", s.State)
	}
	assessment, err := registry.AssessIdentity(*s.Resolution)
	if err != nil {
		s.BlockLocked("registry validation failed: "+err.Error(), "Contact support or update the compatibility registry.")
		return compat.CompatibilityAssessment{}, err
	}
	s.Assessment = &assessment
	if !assessment.EligibleForSetupReview {
		s.BlockLocked("compatibility status: "+assessment.Status, compatibilityRecoveryHint(assessment.Status))
		return assessment, nil
	}
	s.transitionLocked(StateCompatibilityDecision, "exact profile eligible for owner setup review")
	return assessment, nil
}

func compatibilityRecoveryHint(status string) string {
	switch status {
	case "ambiguous_identity":
		return "Conflicting router identity signals were detected. Connect directly to the primary home router or supply owner-authorized management credentials."
	case "identity_incomplete":
		return "Router model, hardware revision, or firmware could not be completely identified. Authorize local router inspection to collect missing fields."
	case "identified_installability_unverified":
		return "Your router model was identified, but no lab-verified installation and recovery procedure is available for this exact firmware yet."
	default:
		return "This router model or firmware is not currently supported. Your router remains untouched and usable as a normal home router."
	}
}

// EnterOwnerReview moves an eligible session to owner-review, presenting risks
// and installation plan prior to any authorization.
func (s *Session) EnterOwnerReview(reviewNote string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.State == StateOwnerReview {
		return nil
	}
	if s.State != StateCompatibilityDecision || s.Assessment == nil || !s.Assessment.EligibleForSetupReview {
		return fmt.Errorf("onboarding: cannot enter owner review from state %s", s.State)
	}
	s.OwnerReviewNote = strings.TrimSpace(reviewNote)
	s.transitionLocked(StateOwnerReview, "awaiting explicit owner authorization")
	return nil
}

// AuthorizeProvisioning records explicit owner consent before package install.
func (s *Session) AuthorizeProvisioning(confirmation string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.State == StateAuthorizedProvisioning && s.OwnerAuthorized {
		return nil
	}
	if s.State != StateOwnerReview {
		return fmt.Errorf("onboarding: cannot authorize provisioning from state %s", s.State)
	}
	if strings.TrimSpace(confirmation) == "" {
		return errors.New("onboarding: explicit owner authorization confirmation is required")
	}
	if s.Assessment == nil || !s.Assessment.EligibleForSetupReview {
		s.BlockLocked("missing eligible compatibility assessment", "Re-run discovery and compatibility assessment.")
		return errors.New("onboarding: router not eligible for setup")
	}
	s.OwnerAuthorized = true
	s.transitionLocked(StateAuthorizedProvisioning, "owner authorized provisioning")
	return nil
}

// StartAgentVerification records provisioning completion and begins agent verification.
func (s *Session) StartAgentVerification(provisioningID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.State == StateAgentVerification && s.ProvisioningID == provisioningID {
		return nil
	}
	if s.State != StateAuthorizedProvisioning || !s.OwnerAuthorized {
		return fmt.Errorf("onboarding: cannot verify agent from state %s", s.State)
	}
	if strings.TrimSpace(provisioningID) == "" {
		return errors.New("onboarding: provisioning ID required")
	}
	s.ProvisioningID = provisioningID
	s.transitionLocked(StateAgentVerification, "verifying installed router agent")
	return nil
}

// CompleteRegistration marks the router onboarded after agent verification succeeds.
func (s *Session) CompleteRegistration(routerDeviceID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.State == StateRegistered && s.RouterDeviceID == routerDeviceID {
		return nil
	}
	if s.State != StateAgentVerification {
		return fmt.Errorf("onboarding: cannot complete registration from state %s", s.State)
	}
	if strings.TrimSpace(routerDeviceID) == "" {
		return errors.New("onboarding: router device ID required")
	}
	s.RouterDeviceID = routerDeviceID
	s.transitionLocked(StateRegistered, "router registered: "+routerDeviceID)
	return nil
}

// CancelByOwner safely aborts onboarding prior to completion.
func (s *Session) CancelByOwner(reason string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.State == StateRegistered {
		return errors.New("onboarding: cannot cancel an already registered router")
	}
	if strings.TrimSpace(reason) == "" {
		reason = "cancelled by owner"
	}
	s.OwnerAuthorized = false
	s.BlockLocked(reason, "No router changes were committed; restart onboarding when ready.")
	return nil
}

// Block transitions the session into a safe blocked state with explanation.
func (s *Session) Block(reason, recoveryHint string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.BlockLocked(reason, recoveryHint)
}

func (s *Session) BlockLocked(reason, recoveryHint string) {
	if s.State == StateBlocked && s.BlockedReason == reason {
		return
	}
	s.BlockedReason = strings.TrimSpace(reason)
	s.RecoveryHint = strings.TrimSpace(recoveryHint)
	s.transitionLocked(StateBlocked, s.BlockedReason)
}

// Snapshot returns a mutex-free copy of the session fields for JSON serialization.
type Snapshot struct {
	ID              string                          `json:"id"`
	State           State                           `json:"state"`
	PreviousState   State                           `json:"previous_state,omitempty"`
	LocalInterface  *compat.LocalIPv4Interface      `json:"local_interface,omitempty"`
	Gateway         *compat.GatewayCandidate        `json:"gateway,omitempty"`
	Observations    []compat.Observation            `json:"observations,omitempty"`
	HardwareSpecs   *compat.HardwareSpecs           `json:"hardware_specs,omitempty"`
	Resolution      *compat.IdentityResolution      `json:"resolution,omitempty"`
	Assessment      *compat.CompatibilityAssessment `json:"assessment,omitempty"`
	OwnerAuthorized bool                            `json:"owner_authorized"`
	OwnerReviewNote string                          `json:"owner_review_note,omitempty"`
	ProvisioningID  string                          `json:"provisioning_id,omitempty"`
	RouterDeviceID  string                          `json:"router_device_id,omitempty"`
	BlockedReason   string                          `json:"blocked_reason,omitempty"`
	RecoveryHint    string                          `json:"recovery_hint,omitempty"`
	UpdatedAt       time.Time                       `json:"updated_at"`
	History         []TransitionEvent               `json:"history"`
}

func (s *Session) Snapshot() Snapshot {
	s.mu.Lock()
	defer s.mu.Unlock()
	return Snapshot{
		ID:              s.ID,
		State:           s.State,
		PreviousState:   s.PreviousState,
		LocalInterface:  s.LocalInterface,
		Gateway:         s.Gateway,
		Observations:    append([]compat.Observation(nil), s.Observations...),
		HardwareSpecs:   s.HardwareSpecs,
		Resolution:      s.Resolution,
		Assessment:      s.Assessment,
		OwnerAuthorized: s.OwnerAuthorized,
		OwnerReviewNote: s.OwnerReviewNote,
		ProvisioningID:  s.ProvisioningID,
		RouterDeviceID:  s.RouterDeviceID,
		BlockedReason:   s.BlockedReason,
		RecoveryHint:    s.RecoveryHint,
		UpdatedAt:       s.UpdatedAt,
		History:         append([]TransitionEvent(nil), s.History...),
	}
}
