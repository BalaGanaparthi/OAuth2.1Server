"""Client management API router."""

import json
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from app.database import get_db
from app.schemas.client import ClientCreate, ClientCreateResponse, ClientResponse, ClientUpdate
from app.services import oauth_service

router = APIRouter(prefix="/clients", tags=["clients"])


@router.post("", response_model=ClientCreateResponse, status_code=201)
async def create_client(
    client_data: ClientCreate,
    db: Session = Depends(get_db),
):
    """
    Register a new OAuth client.

    Returns the client details including the client_secret.
    IMPORTANT: The client_secret is only returned once at creation time.
    """
    client, client_secret = oauth_service.create_client(db, client_data)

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
    db: Session = Depends(get_db),
):
    """List all registered OAuth clients."""
    clients = oauth_service.list_clients(db, skip=skip, limit=limit)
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
async def get_client(
    client_id: str,
    db: Session = Depends(get_db),
):
    """Get a specific OAuth client by client_id."""
    client = oauth_service.get_client_by_client_id(db, client_id)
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
async def update_client(
    client_id: str,
    client_data: ClientUpdate,
    db: Session = Depends(get_db),
):
    """Update an OAuth client."""
    client = oauth_service.get_client_by_client_id(db, client_id)
    if not client:
        raise HTTPException(status_code=404, detail="Client not found")

    update_data = client_data.model_dump(exclude_unset=True)

    if "redirect_uris" in update_data:
        update_data["redirect_uris"] = json.dumps(update_data["redirect_uris"])

    if "grant_types" in update_data:
        update_data["grant_types"] = json.dumps(update_data["grant_types"])

    for field, value in update_data.items():
        setattr(client, field, value)

    db.commit()
    db.refresh(client)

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
async def delete_client(
    client_id: str,
    db: Session = Depends(get_db),
):
    """Delete an OAuth client."""
    client = oauth_service.get_client_by_client_id(db, client_id)
    if not client:
        raise HTTPException(status_code=404, detail="Client not found")

    db.delete(client)
    db.commit()
    return None
