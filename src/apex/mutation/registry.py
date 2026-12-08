# src/apex/mutation/registry.py
"""Registry of resources this scan created, for own-resources-only cleanup."""

from __future__ import annotations

from apex.models.core import CreatedResource


class CreatedResourceRegistry:
    """The single authority for "ours to delete".

    Only resources created by this scan — via a planned workflow's create
    step, under the owner's session — are ever registered. Cleanup DELETEs
    are gated on membership here, so a workflow can never delete a
    researcher-supplied known resource or a resource it did not create.
    """

    def __init__(self) -> None:
        self._resources: dict[tuple[str, str], CreatedResource] = {}

    def register(self, resource: CreatedResource) -> None:
        self._resources[resource.key()] = resource

    def contains(self, resource: CreatedResource) -> bool:
        return resource.key() in self._resources

    def remove(self, resource: CreatedResource) -> None:
        self._resources.pop(resource.key(), None)

    def all(self) -> list[CreatedResource]:
        return list(self._resources.values())

    def __len__(self) -> int:
        return len(self._resources)
