from providers.lm_studio import LMStudioProvider


class ProviderRegistry:

    def __init__(self):
        self.providers = {
            "lm_studio": LMStudioProvider()
        }

    def get_provider(self, provider_name: str):
        provider = self.providers.get(provider_name)

        if provider is None:
            raise ValueError(
                f"Unknown provider: {provider_name}"
            )

        return provider