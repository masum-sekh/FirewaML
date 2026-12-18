import pytest

from providers.lm_studio import LMStudioProvider


@pytest.mark.asyncio
async def test_lm_studio_connection():

    provider = LMStudioProvider()

    result = await provider.list_models()

    assert "data" in result
    assert len(result["data"]) > 0


@pytest.mark.asyncio
async def test_lm_studio_chat():

    provider = LMStudioProvider()

    models = await provider.list_models()
    model_id = models["data"][0]["id"]

    result = await provider.chat_completion(
        model=model_id,
        messages=[
            {
                "role": "user",
                "content": "Reply with: FirewaML connection successful"
            }
        ],
        temperature=0
    )

    assert "choices" in result
    assert len(result["choices"]) > 0
    assert result["choices"][0]["message"]["content"]