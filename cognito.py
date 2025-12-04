import boto3
import hmac
import hashlib
import base64
from botocore.exceptions import ClientError
from app.core.config import settings


class CognitoClient:
    def __init__(self):
        self.client = boto3.client(
            'cognito-idp',
            region_name=settings.aws_region,
            aws_access_key_id=settings.aws_access_key_id or None,
            aws_secret_access_key=settings.aws_secret_access_key or None
        )
        self.user_pool_id = settings.cognito_user_pool_id
        self.client_id = settings.cognito_client_id
        self.client_secret = settings.cognito_client_secret

    def _get_secret_hash(self, email: str) -> str:
        """Generate secret hash for Cognito operations"""
        if not self.client_secret:
            return None
        
        message = email + self.client_id
        dig = hmac.new(
            str(self.client_secret).encode('utf-8'),
            msg=str(message).encode('utf-8'),
            digestmod=hashlib.sha256
        ).digest()
        return base64.b64encode(dig).decode()

    def signup(self, email: str, password: str, full_name: str = None):
        """Sign up a new user"""
        try:
            params = {
                'ClientId': self.client_id,
                'Username': email,
                'Password': password,
                'UserAttributes': [
                    {'Name': 'email', 'Value': email},
                ]
            }
            
            if full_name:
                params['UserAttributes'].append({'Name': 'name', 'Value': full_name})
            
            if self.client_secret:
                params['SecretHash'] = self._get_secret_hash(email)
            
            response = self.client.sign_up(**params)
            return response
            
        except ClientError as e:
            raise Exception(f"Signup failed: {e.response['Error']['Message']}")

    def confirm_signup(self, email: str, confirmation_code: str):
        """Confirm user signup with verification code"""
        try:
            params = {
                'ClientId': self.client_id,
                'Username': email,
                'ConfirmationCode': confirmation_code,
            }
            
            if self.client_secret:
                params['SecretHash'] = self._get_secret_hash(email)
            
            response = self.client.confirm_sign_up(**params)
            return response
            
        except ClientError as e:
            raise Exception(f"Email verification failed: {e.response['Error']['Message']}")

    def login(self, email: str, password: str):
        """Authenticate user login"""
        try:
            params = {
                'ClientId': self.client_id,
                'AuthFlow': 'USER_PASSWORD_AUTH',
                'AuthParameters': {
                    'USERNAME': email,
                    'PASSWORD': password,
                }
            }
            
            if self.client_secret:
                params['AuthParameters']['SECRET_HASH'] = self._get_secret_hash(email)
            
            response = self.client.initiate_auth(**params)
            return response
            
        except ClientError as e:
            raise Exception(f"Login failed: {e.response['Error']['Message']}")

    def forgot_password(self, email: str):
        """Initiate forgot password flow"""
        try:
            params = {
                'ClientId': self.client_id,
                'Username': email,
            }
            
            if self.client_secret:
                params['SecretHash'] = self._get_secret_hash(email)
            
            response = self.client.forgot_password(**params)
            return response
            
        except ClientError as e:
            raise Exception(f"Forgot password failed: {e.response['Error']['Message']}")

    def confirm_forgot_password(self, email: str, confirmation_code: str, new_password: str):
        """Confirm forgot password with verification code"""
        try:
            params = {
                'ClientId': self.client_id,
                'Username': email,
                'ConfirmationCode': confirmation_code,
                'Password': new_password,
            }
            
            if self.client_secret:
                params['SecretHash'] = self._get_secret_hash(email)
            
            response = self.client.confirm_forgot_password(**params)
            return response
            
        except ClientError as e:
            raise Exception(f"Confirm forgot password failed: {e.response['Error']['Message']}")


# Create a global instance
cognito_client = CognitoClient()
