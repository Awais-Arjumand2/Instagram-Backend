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
