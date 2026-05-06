package audit_test

import (
	"testing"

	"github.com/gxqs/core/crypto/slhdsa"
	"github.com/gxqs/core/enterprise/audit"
	"github.com/gxqs/core/types"
)

func TestAuditLogAppendAndVerify(t *testing.T) {
	kp, err := slhdsa.GenerateKey(nil)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}

	al, err := audit.NewAuditLog(kp)
	if err != nil {
		t.Fatalf("NewAuditLog: %v", err)
	}

	var entity types.Address
	entity[0] = 0x42

	for i := 0; i < 3; i++ {
		if _, err := al.Append(audit.OpTransfer, entity, []byte("metadata")); err != nil {
			t.Fatalf("Append[%d]: %v", i, err)
		}
	}

	if al.Len() != 3 {
		t.Fatalf("expected 3 entries, got %d", al.Len())
	}

	root := al.Root()
	if root == ([32]byte{}) {
		t.Fatal("Root should not be zero")
	}

	if err := al.Verify(0, 3, kp.Public); err != nil {
		t.Fatalf("Verify: %v", err)
	}
}

func TestAuditLogNilSignerRejected(t *testing.T) {
	if _, err := audit.NewAuditLog(nil); err == nil {
		t.Fatal("expected error for nil signer")
	}
}

func TestAuditLogEntryOutOfRange(t *testing.T) {
	kp, err := slhdsa.GenerateKey(nil)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	al, _ := audit.NewAuditLog(kp)
	if _, err := al.Entry(0); err == nil {
		t.Fatal("expected error for index 0 on empty log")
	}
}

func TestAuditLogVerifyIntegrityEmpty(t *testing.T) {
	kp, err := slhdsa.GenerateKey(nil)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	al, _ := audit.NewAuditLog(kp)
	if err := al.VerifyIntegrity(kp.Public); err != nil {
		t.Fatalf("VerifyIntegrity on empty log: %v", err)
	}
}

func TestAuditLogVerifyIntegrityValid(t *testing.T) {
	kp, err := slhdsa.GenerateKey(nil)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	al, _ := audit.NewAuditLog(kp)

	var entity types.Address
	entity[0] = 0x07
	for i := 0; i < 4; i++ {
		if _, err := al.Append(audit.OpStake, entity, []byte("stake-meta")); err != nil {
			t.Fatalf("Append[%d]: %v", i, err)
		}
	}

	if err := al.VerifyIntegrity(kp.Public); err != nil {
		t.Fatalf("VerifyIntegrity: %v", err)
	}
}

