from uuid import UUID

from pydantic import BaseModel, EmailStr, Field


class LoginRequest(BaseModel):
    email: EmailStr
    password: str = Field(min_length=1, max_length=1024)


class RegisterRequest(BaseModel):
    email: EmailStr
    password: str = Field(min_length=12, max_length=1024)


class RegistrationStatus(BaseModel):
    enabled: bool


class LoginResponse(BaseModel):
    mfa_required: bool
    mfa_setup_required: bool = False
    csrf_token: str
    user: "UserOut | None" = None


class UserOut(BaseModel):
    id: UUID
    email: EmailStr
    roles: list[str]
    permissions: list[str]
    mfa_enabled: bool


class MeResponse(BaseModel):
    user: UserOut
    csrf_token: str


class MFAVerifyRequest(BaseModel):
    code: str = Field(min_length=6, max_length=32)


class MFAEnrollResponse(BaseModel):
    secret: str
    otpauth_url: str


class MFAConfirmResponse(BaseModel):
    recovery_codes: list[str]
    user: UserOut
    csrf_token: str


class MFADisableRequest(BaseModel):
    password: str = Field(min_length=1)
    code: str = Field(min_length=6, max_length=32)


class MFAResetRequest(BaseModel):
    password: str = Field(min_length=1, max_length=1024)
    reason: str = Field(min_length=3, max_length=1000)
