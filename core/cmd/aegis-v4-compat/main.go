package main

import (
	"aegis-core/v4/compat"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"time"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
func run() error {
	file := flag.String("registry", "", "registry JSON path")
	validateOnly := flag.Bool("validate", false, "validate registry JSON and exit")
	discover := flag.Bool("discover", false, "run bounded local IPv4 router discovery (gateway, SSDP, mDNS)")
	wait := flag.Duration("wait", 1500*time.Millisecond, "discovery wait window (up to 5s)")
	manufacturer := flag.String("manufacturer", "", "exact manufacturer")
	model := flag.String("model", "", "exact model")
	revision := flag.String("revision", "", "exact hardware revision")
	firmware := flag.String("firmware", "", "exact firmware version")
	region := flag.String("region", "", "exact region")
	isp := flag.String("isp-customization", "", "exact ISP customization or 'none'")
	flag.Parse()
	if *discover {
		return runDiscover(*wait)
	}
	if *file == "" {
		return fmt.Errorf("requires -registry or -discover")
	}
	f, err := os.Open(*file)
	if err != nil {
		return err
	}
	defer f.Close()
	dec := json.NewDecoder(io.LimitReader(f, 8<<20))
	dec.DisallowUnknownFields()
	var r compat.Registry
	if err = dec.Decode(&r); err != nil {
		return err
	}
	var extra any
	if err = dec.Decode(&extra); err != io.EOF {
		return fmt.Errorf("registry has trailing data")
	}
	if err = r.Validate(); err != nil {
		return err
	}
	if *validateOnly {
		return json.NewEncoder(os.Stdout).Encode(map[string]any{
			"status":  "valid",
			"version": r.Version,
			"devices": len(r.Devices),
		})
	}
	k := compat.Key{Manufacturer: *manufacturer, Model: *model, Revision: *revision, Firmware: *firmware, Region: *region, ISPCustomization: *isp}
	if err = k.Validate(); err != nil {
		return err
	}
	d, ok := r.Find(k)
	if !ok {
		fmt.Println(`{"status":"unknown","level":0}`)
		return nil
	}
	return json.NewEncoder(os.Stdout).Encode(struct {
		Status string        `json:"status"`
		Level  compat.Level  `json:"level"`
		Device compat.Device `json:"device"`
	}{"evidence-recorded-not-verified", d.Assessment(), d})
}

func runDiscover(wait time.Duration) error {
	ctx, cancel := context.WithTimeout(context.Background(), wait+2*time.Second)
	defer cancel()
	gateways, gwErr := compat.DefaultGateways()
	ssdp, ssdpErr := compat.DiscoverLocalRouters(ctx, wait)
	ifaces, _ := compat.LocalIPv4Interfaces()
	var mdns []compat.MDNSAdvertisement
	for _, iface := range ifaces {
		if iface.Multicast {
			ads, err := compat.DiscoverMDNS(ctx, iface.Address, wait)
			if err == nil {
				mdns = append(mdns, ads...)
			}
		}
	}
	correlated := compat.CorrelateDiscovery(gateways, ssdp, mdns)
	payload := map[string]any{
		"gateways":   gateways,
		"correlated": correlated,
		"ssdp":       ssdp,
		"mdns":       mdns,
	}
	if gwErr != nil {
		payload["gateway_error"] = gwErr.Error()
	}
	if ssdpErr != nil {
		payload["ssdp_error"] = ssdpErr.Error()
	}
	return json.NewEncoder(os.Stdout).Encode(payload)
}
