"""Docker's implicit image tag, shared by routing and resource identity."""

from .connection import connection_digest


def normalize_image_ref(image: str) -> str:
    """Make the implicit latest tag explicit without changing a digest or tag."""
    if not isinstance(image, str) or not image or image != image.strip():
        raise ValueError("A Docker image reference without surrounding whitespace is required")
    last_component = image.rsplit("/", 1)[-1]
    return image if ":" in last_component else f"{image}:latest"


def container_name_for_image(image_name: str, owner_did: str) -> str:
    """Stable resource identity shared by load, restore and unload."""
    return f"mcp-{connection_digest(normalize_image_ref(image_name), owner_did)}"
