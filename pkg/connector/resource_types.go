package connector

import (
	v2 "github.com/conductorone/baton-sdk/pb/c1/connector/v2"
	"github.com/conductorone/baton-sdk/pkg/annotations"
)

var (
	userResourceType = &v2.ResourceType{
		Id:          "user",
		DisplayName: "User",
		Traits: []v2.ResourceType_Trait{
			v2.ResourceType_TRAIT_USER,
		},
		Annotations: annotations.New(&v2.SkipEntitlementsAndGrants{}),
	}
	groupResourceType = &v2.ResourceType{
		Id:          "group",
		DisplayName: "Group",
		Traits: []v2.ResourceType_Trait{
			v2.ResourceType_TRAIT_GROUP,
		},
		Annotations: annotations.New(&v2.SkipEntitlements{}),
	}
	userAccountResourceType = &v2.ResourceType{
		Id:          "userAccount",
		DisplayName: "User Account",
		Traits: []v2.ResourceType_Trait{
			v2.ResourceType_TRAIT_USER,
		},
		Annotations: annotations.New(&v2.SkipEntitlements{}, &v2.TypeScopedGrants{}),
	}
	siteResourceType = &v2.ResourceType{
		Id:          "site",
		DisplayName: "Site",
		Annotations: annotations.New(&v2.SkipEntitlements{}),
	}
	userGroupResourceType = &v2.ResourceType{
		Id:          "userGroup",
		DisplayName: "User Group",
		Traits: []v2.ResourceType_Trait{
			v2.ResourceType_TRAIT_GROUP,
		},
		Annotations: annotations.New(&v2.SkipEntitlements{}),
	}
	roleResourceType = &v2.ResourceType{
		Id:          "role",
		DisplayName: "Role",
		Traits: []v2.ResourceType_Trait{
			v2.ResourceType_TRAIT_ROLE,
		},
		Annotations: annotations.New(&v2.SkipEntitlements{}, &v2.SkipGrants{}),
	}
	privilegeResourceType = &v2.ResourceType{
		Id:          "privilege",
		DisplayName: "Privilege",
		Traits: []v2.ResourceType_Trait{
			v2.ResourceType_TRAIT_ROLE,
		},
		Annotations: annotations.New(&v2.SkipEntitlements{}, &v2.SkipGrants{}),
	}
	managedDeviceResourceType = &v2.ResourceType{
		Id:          "managedDevice",
		DisplayName: "Managed Device",
		Traits: []v2.ResourceType_Trait{
			v2.ResourceType_TRAIT_MANAGED_DEVICE,
		},
		// Opt-in: existing API roles may lack Read Computers and Read Mobile Devices.
		Annotations: annotations.New(&v2.OptInRequired{}, &v2.SkipEntitlements{}, &v2.TypeScopedGrants{}),
	}
)
