from abc import ABC, abstractmethod


class BaseProvider(ABC):

    @abstractmethod
    async def list_models(self):
        pass

    @abstractmethod
    async def chat_completion(
        self,
        model: str,
        messages: list,
        **kwargs
    ):
        pass