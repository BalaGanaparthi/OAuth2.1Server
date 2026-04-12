"""Client management API router."""

import json

from fastapi import APIRouter, HTTPException

from app.storage import get_storage
from app.schemas.client import ClientCreate, ClientCreateResponse, ClientResponse, ClientUpdate
from app.services import oauth_service

router = APIRouter(prefix="/clients", tags=["clients"])


@router.post("", response_model=ClientCreateResponse, status_code=201)
async def create_client(client_data: ClientCreate):
    """
    Register a new OAuth client.

    Returns the client details including the client_secret.
    IMPORTANT: The client_secret is only returned once at creation time.
    """
    client, client_secret = oauth_service.create_client(client_data)

    return ClientCreateResponse(
        id=client.id,
        client_id=client.client_id,
        client_secret=client_secret,
        name=client.name,
        description=client.description,
        redirect_uris=client.get_redirect_uris(),
        grant_types=client.get_grant_types(),
        scopes=client.scopes,
        is_confidential=client.is_confidential,
        is_active=client.is_active,
        created_at=client.created_at,
    )


@router.get("", response_model=list[ClientResponse])
async def list_clients(
    skip: int = 0,
    limit: int = 100,
):
    """List all registered OAuth clients."""
    clients = oauth_service.list_clients(skip=skip, limit=limit)
    return [
        ClientResponse(
            id=c.id,
            client_id=c.client_id,
            name=c.name,
            description=c.description,
            redirect_uris=c.get_redirect_uris(),
            grant_types=c.get_grant_types(),
            scopes=c.scopes,
            is_confidential=c.is_confidential,
            is_active=c.is_active,
            created_at=c.created_at,
        )
        for c in clients
    ]


@router.get("/{client_id}", response_model=ClientResponse)
async def get_client(client_id: str):
    """Get a specific OAuth client by client_id."""
    client = oauth_service.get_client_by_client_id(client_id)
    if not client:
        raise HTTPException(status_code=404, detail="Client not found")

    return ClientResponse(
        id=client.id,
        client_id=client.client_id,
        name=client.name,
        description=client.description,
        redirect_uris=client.get_redirect_uris(),
        grant_types=client.get_grant_types(),
        scopes=client.scopes,
        is_confidential=client.is_confidential,
        is_active=client.is_active,
        created_at=client.created_at,
    )


@router.patch("/{client_id}", response_model=ClientResponse)
async def update_client(client_id: str, client_data: ClientUpdate):
    """Update an OAuth client."""
    storage = get_storage()
    client = oauth_service.get_client_by_client_id(client_id)
    if not client:
        raise HTTPException(status_code=404, detail="Client not found")

    update_data = client_data.model_dump(exclude_unset=True)

    if "redirect_uris" in update_data:
        client.redirect_uris = json.dumps(update_data.pop("redirect_uris"))

    if "grant_types" in update_data:
        client.grant_types = json.dumps(update_data.pop("grant_types"))

    for field, value in update_data.items():
        if hasattr(client, field):
            setattr(client, field, value)

    storage.update_client(client)

    return ClientResponse(
        id=client.id,
        client_id=client.client_id,
        name=client.name,
        description=client.description,
        redirect_uris=client.get_redirect_uris(),
        grant_types=client.get_grant_types(),
        scopes=client.scopes,
        is_confidential=client.is_confidential,
        is_active=client.is_active,
        created_at=client.created_at,
    )


@router.delete("/{client_id}", status_code=204)
async def delete_client(client_id: str):
    """Delete an OAuth client."""
    storage = get_storage()
    client = oauth_service.get_client_by_client_id(client_id)
    if not client:
        raise HTTPException(status_code=404, detail="Client not found")

    storage.delete_client(client_id)
    return None
