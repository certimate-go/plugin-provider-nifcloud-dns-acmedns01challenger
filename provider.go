package main

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"time"

	"github.com/certimate-go/certimate/pkg/core"
	upstream "github.com/go-acme/lego/v5/providers/dns/nifcloud"
)

const (
	providerType = "nifcloud-dns"
	accessType   = "nifcloud-dns"
)

type accessConfig struct {
	AccessKeyId     setting `json:"accessKeyId"`
	SecretAccessKey setting `json:"secretAccessKey"`
}

func (c accessConfig) validate() error {
	if c.AccessKeyId == "" {
		return fmt.Errorf("DNS access config requires %s", "accessKeyId")
	}
	if c.SecretAccessKey == "" {
		return fmt.Errorf("DNS access config requires %s", "secretAccessKey")
	}
	return nil
}

type providerConfig struct {
	dnsSettings
	HttpTimeout setting `json:"httpTimeout"`
}

func newChallenger(access accessConfig, opts providerConfig) (core.ACMEChallenger, error) {
	if err := access.validate(); err != nil {
		return nil, err
	}
	values := map[string]string{
		"NIFCLOUD_ACCESS_KEY_ID":     string(access.AccessKeyId),
		"NIFCLOUD_SECRET_ACCESS_KEY": string(access.SecretAccessKey),
		"NIFCLOUD_HTTP_TIMEOUT":      string(opts.HttpTimeout),
	}
	if opts.TTL > 0 {
		values["NIFCLOUD_TTL"] = strconv.Itoa(opts.TTL)
	}
	restore, err := withEnvironment(values)
	if err != nil {
		return nil, err
	}
	defer restore()
	return upstream.NewDNSProvider()
}

func (*server) RuntimeConfig(context.Context) (json.RawMessage, error) {
	defaults := upstream.NewDefaultConfig()
	return json.Marshal(map[string]any{
		"propagation_timeout_seconds":          defaults.PropagationTimeout / time.Second,
		"propagation_polling_interval_seconds": defaults.PollingInterval / time.Second,
		"sequential":                           false,
		"sequence_interval_seconds":            0,
	})
}
