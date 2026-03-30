package config

import (
	"testing"
	"time"
)

func TestDefaultNodeConfig(t *testing.T) {
	cfg := DefaultNodeConfig()
	if err := cfg.Validate(); err != nil {
		t.Fatalf("default config invalid: %v", err)
	}
}

func TestValidate_ZeroChainID(t *testing.T) {
	cfg := DefaultNodeConfig()
	cfg.Chain.ID = 0
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected error for zero chain ID")
	}
}

func TestValidate_FinalityLessThanBlockTime(t *testing.T) {
	cfg := DefaultNodeConfig()
	cfg.Consensus.FinalityTimeout = 100 * time.Millisecond
	cfg.Consensus.BlockTime = 400 * time.Millisecond
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected error when finality_timeout < block_time")
	}
}

func TestValidate_ValidatorNoKeyFile(t *testing.T) {
	cfg := DefaultNodeConfig()
	cfg.Validator.Enabled = true
	cfg.Validator.MLDSAKeyFile = ""
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected error when validator enabled but no key file")
	}
}

func TestValidate_ValidatorWithKeyFile(t *testing.T) {
	cfg := DefaultNodeConfig()
	cfg.Validator.Enabled = true
	cfg.Validator.MLDSAKeyFile = "/path/to/key.pem"
	if err := cfg.Validate(); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
}
