import { Body, Controller, Post } from '@nestjs/common';
import { AuthService } from './auth.service';
import type {
  LoginPayload,
  SignUpPayload,
} from './interfaces/auth-payload.interface';

@Controller('auth')
export class AuthController {
  constructor(private authService: AuthService) {}

  @Post('signup')
  signup(@Body() body: SignUpPayload) {
    return this.authService.signup(body);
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
