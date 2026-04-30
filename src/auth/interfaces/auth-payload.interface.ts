export interface SignUpInitPayload {
  firstName: string;
  lastName: string;
  email: string;
}

export interface VerifyOtpPayload {
  userId: string;
  otp: string;
}

export interface CompleteSignupPayload {
  userId: string;
  phoneNumber: string;
  gender: string;
  password: string;
  confirmPassword?: string;
}

export interface LoginPayload {
  email: string;
  password: string;
}

export interface JwtPayload {
  id: string;
  iat?: number;
  exp?: number;
}

export interface ForgotPasswordPayload {
  email: string;
}

export interface ResetPasswordPayload {
  userId: string;
  otp: string;
  newPassword: string;
  confirmPassword: string;
}

export interface GoogleProfile {
  googleId: string;
  email: string;
  firstName: string;
  lastName: string;
}
