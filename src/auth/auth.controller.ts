import { Body, Controller, Post } from '@nestjs/common';
import { AuthService } from './auth.service';
import type {
  LoginPayload,
  SignUpInitPayload,
  VerifyOtpPayload,
  CompleteSignupPayload,
} from './interfaces/auth-payload.interface';

@Controller('auth')
export class AuthController {
  constructor(private authService: AuthService) {}

  @Post('signup')
  signup(@Body() body: SignUpInitPayload) {
    return this.authService.signup(body);
  }

  @Post('verify-otp')
  verifyOtp(@Body() body: VerifyOtpPayload) {
    return this.authService.verifyOtp(body);
  }

  @Post('complete-signup')
  async completeSignup(@Body() body: CompleteSignupPayload) {
    return await this.authService.completeSignup(body);
  }

  @Post('login')
  login(@Body() body: LoginPayload) {
    return this.authService.login(body);
  }

  @Post('refresh')
  refresh(@Body() body: { refreshToken: string }) {
    return this.authService.refreshToken(body.refreshToken);
  }
}
