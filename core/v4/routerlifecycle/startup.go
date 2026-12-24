// Package routerlifecycle manages model-specific service startup adapters,
// 4-state health reporting, scoped backup/rollback, and router network preservation.
package routerlifecycle

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"
)

var validServiceName = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}$`)

// CommandRunner executes service control commands and is injectable for tests.
type CommandRunner func(ctx context.Context, binary string, args []string) (string, error)

// ServiceAdapter abstracts router-specific init mechanisms without assuming systemd.
type ServiceAdapter interface {
	Kind() string
	RenderServiceDefinition(binaryPath, configPath string) string
	Start(ctx context.Context) error
	Stop(ctx context.Context) error
	Restart(ctx context.Context) error
	Status(ctx context.Context) (string, error)
}

type genericAdapter struct {
	kind   string
	name   string
	runner CommandRunner
}

// NewServiceAdapter creates a startup adapter for procd, systemd, init.d, busybox, or vendor init.
func NewServiceAdapter(kind, serviceName string, runner CommandRunner) (ServiceAdapter, error) {
	k := strings.ToLower(strings.TrimSpace(kind))
	switch k {
	case "procd", "systemd", "init.d", "busybox", "vendor":
	default:
		return nil, fmt.Errorf("unsupported init mechanism: %q", kind)
	}
	if !validServiceName.MatchString(serviceName) {
		return nil, errors.New("invalid service name")
	}
	if runner == nil {
		runner = func(context.Context, string, []string) (string, error) {
			return "", errors.New("no service command runner configured")
		}
	}
	return &genericAdapter{kind: k, name: serviceName, runner: runner}, nil
}

func (a *genericAdapter) Kind() string { return a.kind }

func (a *genericAdapter) RenderServiceDefinition(binaryPath, configPath string) string {
	switch a.kind {
	case "procd":
		return fmt.Sprintf("#!/bin/sh /etc/rc.common\nSTART=95\nSTOP=10\nUSE_PROCD=1\nstart_service() {\n  procd_open_instance\n  procd_set_param command %s -config %s\n  procd_set_param respawn 3600 5 0\n  procd_close_instance\n}\n", binaryPath, configPath)
	case "systemd":
		return fmt.Sprintf("[Unit]\nDescription=Aegis v4 Router Agent (%s)\nAfter=network-online.target\n\n[Service]\nExecStart=%s -config %s\nRestart=on-failure\nRestartSec=5\nNoNewPrivileges=yes\n\n[Install]\nWantedBy=multi-user.target\n", a.name, binaryPath, configPath)
	case "init.d", "busybox":
		return fmt.Sprintf("#!/bin/sh\ncase \"$1\" in\n  start) %s -config %s & ;;\n  stop) killall %s 2>/dev/null || true ;;\n  restart) \"$0\" stop; \"$0\" start ;;\nesac\n", binaryPath, configPath, a.name)
	default:
		return fmt.Sprintf("# vendor service wrapper for %s -> %s (%s)\n", a.name, binaryPath, configPath)
	}
}

func (a *genericAdapter) Start(ctx context.Context) error   { return a.execAction(ctx, "start") }
func (a *genericAdapter) Stop(ctx context.Context) error    { return a.execAction(ctx, "stop") }
func (a *genericAdapter) Restart(ctx context.Context) error { return a.execAction(ctx, "restart") }
func (a *genericAdapter) Status(ctx context.Context) (string, error) {
	bin, args := a.commandFor("status")
	return a.runner(ctx, bin, args)
}

func (a *genericAdapter) execAction(ctx context.Context, action string) error {
	bin, args := a.commandFor(action)
	_, err := a.runner(ctx, bin, args)
	return err
}

func (a *genericAdapter) commandFor(action string) (string, []string) {
	switch a.kind {
	case "systemd":
		return "systemctl", []string{action, a.name}
	case "procd", "init.d":
		return "/etc/init.d/" + a.name, []string{action}
	case "busybox":
		return "/etc/rc.d/" + a.name, []string{action}
	default:
		return "service", []string{a.name, action}
	}
}
