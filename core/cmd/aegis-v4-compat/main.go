package main

import (
	"aegis-core/v4/compat"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
func run() error {
	file := flag.String("registry", "", "registry JSON path")
	manufacturer := flag.String("manufacturer", "", "exact manufacturer")
	model := flag.String("model", "", "exact model")
	revision := flag.String("revision", "", "exact hardware revision")
	firmware := flag.String("firmware", "", "exact firmware version")
	region := flag.String("region", "", "exact region")
	isp := flag.String("isp-customization", "", "exact ISP customization or 'none'")
	flag.Parse()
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
