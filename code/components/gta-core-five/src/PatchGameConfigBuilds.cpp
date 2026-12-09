#include <StdInc.h>
#include <Hooking.h>

#include <CrossBuildRuntime.h>
#include <PoolSizesState.h>
#include <RageParser.h>

namespace rage
{
struct fwConfigWithFilter
{
	const char* Build;
	const char* Platforms;
	void* Config;
};
}

// ConfigModelInfo limits that servers can raise with increase_pool_size, these are plain gameconfig values and not pools
static const char* const g_modelInfoIncreases[] = {
	"MaxExtraWeaponModelInfos",
};

static rage::parMemberDefinition* FindMember(rage::parStructure* structure, const char* name)
{
	const auto hash = HashRageString(name);

	for (; structure; structure = structure->m_baseClass)
	{
		for (const auto member : structure->m_members)
		{
			if (member->m_definition && member->m_definition->hash == hash)
			{
				return member->m_definition;
			}
		}
	}

	return nullptr;
}

static void ApplyModelInfoIncreases(void* config)
{
	for (const auto name : g_modelInfoIncreases)
	{
		auto sizeIncreaseEntry = fx::PoolSizeManager::GetIncreaseRequest().find(name);
		if (sizeIncreaseEntry == fx::PoolSizeManager::GetIncreaseRequest().end())
		{
			continue;
		}

		const auto modelInfo = FindMember(rage::GetStructureDefinition("CGameConfig"), "ConfigModelInfo");
		const auto isInline = modelInfo && modelInfo->type == rage::parMemberType::Struct && modelInfo->structType == rage::parStructType::Inline;
		const auto member = isInline ? FindMember(modelInfo->structure, name) : nullptr;

		if (!member || member->type != rage::parMemberType::Int32)
		{
			trace("Couldn't find %s in CGameConfig, not increasing it.\n", name);
			continue;
		}

		// negative means this config entry leaves the value alone, the game skips those when merging
		auto value = (int32_t*)((char*)config + modelInfo->offset + member->offset);
		if (*value >= 0)
		{
			*value += sizeIncreaseEntry->second;
			trace("Increased %s by %d to %d\n", name, sizeIncreaseEntry->second, *value);
		}
	}
}

static bool (*g_orig_rage__fwConfigManager__MatchFilter)(void* self, const rage::fwConfigWithFilter& config);

static bool rage__fwConfigManager__MatchFilter(void* self, const rage::fwConfigWithFilter& config)
{
	auto buildNum = fmt::sprintf("b%d", xbr::GetGameBuild());
	bool matched = (config.Build && strcmp(config.Build, buildNum.c_str()) == 0) || g_orig_rage__fwConfigManager__MatchFilter(self, config);

	// the game merges a matching entry into the active config right after this call
	if (matched && config.Config)
	{
		ApplyModelInfoIncreases(config.Config);
	}

	return matched;
}

static HookFunction hookFunction([]()
{
	auto location = hook::get_pattern("48 8B CF 48 8D 14 D8 E8 ? ? ? ? 84 C0 0F", 7);
	hook::set_call(&g_orig_rage__fwConfigManager__MatchFilter, location);
	hook::call(location, rage__fwConfigManager__MatchFilter);
});
