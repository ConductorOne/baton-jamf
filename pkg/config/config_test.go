package config

import "testing"

// A default or suggested value of true would switch the resource model of existing connectors.
func TestSplitPrivilegesFieldDefaultsOff(t *testing.T) {
	if SplitPrivilegesField.DefaultValue != false {
		t.Errorf("DefaultValue = %v, want false", SplitPrivilegesField.DefaultValue)
	}
	if SplitPrivilegesField.SuggestedValue != nil {
		t.Errorf("SuggestedValue = %v, want nil", SplitPrivilegesField.SuggestedValue)
	}
}
