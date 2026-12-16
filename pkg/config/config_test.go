package config

import "testing"

// A runtime default of true would switch the resource model of every existing connector.
func TestSplitPrivilegesFieldIsOnlySuggested(t *testing.T) {
	if SplitPrivilegesField.DefaultValue != false {
		t.Errorf("DefaultValue = %v, want false", SplitPrivilegesField.DefaultValue)
	}
	if SplitPrivilegesField.SuggestedValue != true {
		t.Errorf("SuggestedValue = %v, want true", SplitPrivilegesField.SuggestedValue)
	}
}
