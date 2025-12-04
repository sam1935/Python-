from fastapi import APIRouter, HTTPException, status
from app.models.auth_models import (
    SignupRequest, 
    LoginRequest, 
    ForgotPasswordRequest,
    ConfirmSignupRequest,
    ConfirmForgotPasswordRequest,
    AuthResponse, 
    MessageResponse
)
from app.core.cognito import cognito_client

router = APIRouter(prefix="/auth", tags=["Authentication"])


@router.post("/signup", response_model=MessageResponse)
async def signup(request: SignupRequest):
    """Register a new user"""
    try:
        response = cognito_client.signup(
            email=request.email,
            password=request.password,
            full_name=request.full_name
        )
        
        return MessageResponse(
            message="User registered successfully. Please check your email for verification code."
        )
        
    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(e)
        )


@router.post("/verification-email", response_model=MessageResponse)
async def verification_email(request: ConfirmSignupRequest):
    """Verify email address with confirmation code"""
    try:
        response = cognito_client.confirm_signup(
            email=request.email,
            confirmation_code=request.confirmation_code
        )
        
        return MessageResponse(
            message="Email verified successfully"
        )
        
    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(e)
        )


@router.post("/login", response_model=AuthResponse)
async def login(request: LoginRequest):
    """Authenticate user and return tokens"""
    try:
        response = cognito_client.login(
            email=request.email,
            password=request.password
        )
        
        auth_result = response['AuthenticationResult']
        
        return AuthResponse(
            access_token=auth_result['AccessToken'],
            refresh_token=auth_result['RefreshToken'],
            token_type="bearer",
            expires_in=auth_result['ExpiresIn']
        )
        
    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=str(e)
        )


@router.post("/forgot-password", response_model=MessageResponse)
async def forgot_password(request: ForgotPasswordRequest):
    """Initiate forgot password flow"""
    try:
        response = cognito_client.forgot_password(email=request.email)
        
        return MessageResponse(
            message="Password reset code sent to your email."
        )
        
    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(e)
        )


@router.post("/confirm-forgot-password", response_model=MessageResponse)
async def confirm_forgot_password(request: ConfirmForgotPasswordRequest):
    """Confirm forgot password with verification code"""
    try:
        response = cognito_client.confirm_forgot_password(
            email=request.email,
            confirmation_code=request.confirmation_code,
            new_password=request.new_password
        )
        
        return MessageResponse(
            message="Password reset successfully."
        )
        
    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(e)
        )
