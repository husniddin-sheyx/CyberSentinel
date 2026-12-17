"""Pydantic schemas for CyberSentinel API."""
from datetime import datetime
from typing import Any, Optional
from pydantic import BaseModel, Field


class UserRegister(BaseModel):
    username: str = Field(min_length=3, max_length=64)
    email: str = Field(min_length=5, max_length=128)
    password: str = Field(min_length=6, max_length=128)
    role: str = Field(default="analyst", pattern="^(admin|analyst|viewer)$")


class UserLogin(BaseModel):
    username: str
    password: str


class TokenPair(BaseModel):
    access_token: str
    refresh_token: str
    token_type: str = "bearer"
    role: str
    username: str


class TelemetryIn(BaseModel):
    flow_id: Optional[str] = None
    src_ip: str
    dst_ip: str
    src_port: int = Field(ge=0, le=65535)
    dst_port: int = Field(ge=0, le=65535)
    protocol: str = Field(default="TCP")
    duration_ms: float = Field(ge=0)
    fwd_packets: int = Field(ge=0)
    bwd_packets: int = Field(ge=0)
    bytes_per_sec: float = Field(ge=0)
    packets_per_sec: float = Field(ge=0)
    syn_flag_count: int = Field(default=0, ge=0)
    ack_flag_count: int = Field(default=0, ge=0)
    rst_flag_count: int = Field(default=0, ge=0)
    true_label: str = "UNKNOWN"


class AlertActionIn(BaseModel):
    status: str = Field(pattern="^(open|acknowledged|false_positive|confirmed)$")
    analyst_feedback: Optional[str] = Field(default=None, pattern="^(confirmed_threat|false_positive)$")


class CaseUpdateIn(BaseModel):
    status: str = Field(pattern="^(new|investigating|closed)$")
    summary: Optional[str] = None


class BotLinkVerifyIn(BaseModel):
    link_code: str
    telegram_chat_id: str


class SimulateStreamIn(BaseModel):
    count: int = Field(default=15, ge=1, le=200)
    attack_ratio: float = Field(default=0.35, ge=0.0, le=1.0)
