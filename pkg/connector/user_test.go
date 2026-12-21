package connector

import (
	"testing"

	"github.com/conductorone/baton-jamf/pkg/client"
)

// TestUserResourceDisplayNameFallback pins the display-name ladder on directory
// users: full_name, then the username, then the email.
func TestUserResourceDisplayNameFallback(t *testing.T) {
	cases := []struct {
		name     string
		user     client.User
		wantName string
	}{
		{
			name:     "full name wins",
			user:     client.User{BaseType: client.BaseType{ID: 1, Name: "jappleseed"}, FullName: "John Appleseed", Email: "john@example.com"},
			wantName: "John Appleseed",
		},
		{
			name:     "no full name falls back to the username",
			user:     client.User{BaseType: client.BaseType{ID: 2, Name: "jappleseed"}, Email: "john@example.com"},
			wantName: "jappleseed",
		},
		{
			name:     "no full name and no username falls back to the email",
			user:     client.User{BaseType: client.BaseType{ID: 3}, Email: "john@example.com"},
			wantName: "john@example.com",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := userResource(&tc.user, nil)
			if err != nil {
				t.Fatalf("userResource: %v", err)
			}
			if got.GetDisplayName() != tc.wantName {
				t.Errorf("display name: got %q, want %q", got.GetDisplayName(), tc.wantName)
			}
		})
	}
}

// TestUserResourceEmptyFullNameLeavesNameFieldsEmpty pins that a directory user
// with no full name still gets a display name, and that first_name, last_name
// and full_name stay in the profile as empty strings rather than dropping out
// of it. Reading those empty fields as a missing display name is the misreading
// this guards against.
func TestUserResourceEmptyFullNameLeavesNameFieldsEmpty(t *testing.T) {
	got, err := userResource(&client.User{
		BaseType: client.BaseType{ID: 4, Name: "jappleseed"},
		Email:    "john@example.com",
	}, nil)
	if err != nil {
		t.Fatalf("userResource: %v", err)
	}
	if got.GetDisplayName() != "jappleseed" {
		t.Fatalf("display name: got %q, want %q", got.GetDisplayName(), "jappleseed")
	}

	fields := got.GetProfile().GetFields()
	for _, field := range []string{"first_name", "last_name", profileFieldFullName} {
		value, ok := fields[field]
		if !ok {
			t.Errorf("profile %s: missing", field)
			continue
		}
		if value.GetStringValue() != "" {
			t.Errorf("profile %s: got %q, want empty", field, value.GetStringValue())
		}
	}
}

// TestUserAccountResourceDisplayNameFallback pins the console-account ladder,
// which has two tiers rather than three: full_name, then the username, with no
// email tier to fall through to.
func TestUserAccountResourceDisplayNameFallback(t *testing.T) {
	cases := []struct {
		name     string
		account  client.UserAccount
		wantName string
	}{
		{
			name:     "full name wins",
			account:  client.UserAccount{BaseType: client.BaseType{ID: 1, Name: "jappleseed"}, FullName: "John Appleseed", Email: "john@example.com"},
			wantName: "John Appleseed",
		},
		{
			name:     "no full name falls back to the username",
			account:  client.UserAccount{BaseType: client.BaseType{ID: 2, Name: "jappleseed"}, Email: "john@example.com"},
			wantName: "jappleseed",
		},
		{
			name:     "no full name and no username does not reach the email",
			account:  client.UserAccount{BaseType: client.BaseType{ID: 3}, Email: "john@example.com"},
			wantName: "",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := userAccountResource(&tc.account, nil)
			if err != nil {
				t.Fatalf("userAccountResource: %v", err)
			}
			if got.GetDisplayName() != tc.wantName {
				t.Errorf("display name: got %q, want %q", got.GetDisplayName(), tc.wantName)
			}
		})
	}
}
