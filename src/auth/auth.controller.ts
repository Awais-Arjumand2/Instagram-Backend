import {
  Body,
  Controller,
  Get,
  Post,
  Req,
  Res,
  UseGuards,
} from '@nestjs/common';
import { AuthService } from './auth.service';
import { GoogleAuthGuard } from './guards/google-auth.guard';
import type {
  LoginPayload,
  SignUpInitPayload,
  VerifyOtpPayload,
  CompleteSignupPayload,
  ForgotPasswordPayload,
  ResetPasswordPayload,
  GoogleProfile,
} from './interfaces/auth-payload.interface';
import type { Request, Response } from 'express';

interface RequestWithUser extends Request {
  user: GoogleProfile;
}

@Controller('auth')
export class AuthController {
  constructor(private authService: AuthService) {}

  @Get('google')
  @UseGuards(GoogleAuthGuard)
  async googleAuth() {}

  @Get('google/callback')
  @UseGuards(GoogleAuthGuard)
  async googleAuthRedirect(@Req() req: RequestWithUser, @Res() res: Response) {
    const result = await this.authService.validateGoogleUser(req.user);

    // In a real app, you'd probably redirect to a frontend URL with tokens
    // res.redirect(`${process.env.FRONTEND_URL}/auth-success?token=${result.accessToken}`);

    return res.status(200).json(result);
  }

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

  @Post('forgot-password')
  forgotPassword(@Body() body: ForgotPasswordPayload) {
    return this.authService.forgotPassword(body);
  }

  @Post('reset-password')
  resetPassword(@Body() body: ResetPasswordPayload) {
    return this.authService.resetPassword(body);
  }
}
