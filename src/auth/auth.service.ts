import {
  Injectable,
  UnauthorizedException,
  BadRequestException,
} from '@nestjs/common';
import { JwtService } from '@nestjs/jwt';
import { UsersService } from '../users/users.service';
import { User } from '../users/users.schema';
import * as bcrypt from 'bcrypt';
import * as crypto from 'crypto';
import * as nodemailer from 'nodemailer';
import {
  JwtPayload,
  LoginPayload,
  SignUpInitPayload,
  VerifyOtpPayload,
  CompleteSignupPayload,
  ForgotPasswordPayload,
  ResetPasswordPayload,
  GoogleProfile,
} from './interfaces/auth-payload.interface';

@Injectable()
export class AuthService {
  private transporter: nodemailer.Transporter;

  constructor(
    private usersService: UsersService,
    private jwtService: JwtService,
  ) {
    this.transporter = nodemailer.createTransport({
      host: 'smtp.titan.email',
      port: 465,
      secure: true, // Titan Mail uses SSL on port 465
      auth: {
        user: 'awais_arjumand@ragzon.com',
        pass: 'Alpha12@etc',
      },
    });
  }

  // Generates 6-digit numeric OTP
  private generateOtp(): string {
    return Math.floor(100000 + Math.random() * 900000).toString();
  }

  async signup(data: SignUpInitPayload) {
    const existingUser = await this.usersService.findByEmail(data.email);

    if (existingUser && existingUser.isVerified) {
      throw new BadRequestException('User already exists');
    }

    const otp = this.generateOtp();
    const hashedOtp = await bcrypt.hash(otp, 10);
    const otpExpiresAt = new Date(Date.now() + 10 * 60 * 1000); // 10 minutes

    let userId: string;

    if (existingUser) {
      // User exists but unverified. Update OTP and resend.
      await this.usersService.updateUser(existingUser._id.toString(), {
        verificationOtp: hashedOtp,
        otpExpiresAt,
      });
      userId = existingUser._id.toString();
    } else {
      // Create fresh unverified user
      const newUser = await this.usersService.create({
        ...data,
        isVerified: false,
        verificationOtp: hashedOtp,
        otpExpiresAt,
      });
      userId = newUser._id.toString();
    }

    // Send the email
    await this.transporter.sendMail({
      from: '"Instagram Clone" <awais_arjumand@ragzon.com>',
      to: data.email,
      subject: 'Your Verification OTP',
      text: `Welcome! Your verification OTP is: ${otp}. It expires in 10 minutes.`,
      html: `<b>Welcome!</b><br>Your verification OTP is: <h2>${otp}</h2><br>It expires in 10 minutes.`,
    });

    return {
      message: 'OTP sent to your email. Please verify to continue.',
      userId,
    };
  }

  async verifyOtp(data: VerifyOtpPayload) {
    const user = await this.usersService.findById(data.userId);

    if (!user) {
      throw new BadRequestException('User not found');
    }

    if (user.otpExpiresAt && user.otpExpiresAt < new Date()) {
      throw new BadRequestException('OTP has expired');
    }

    const isValidOtp = await bcrypt.compare(data.otp, user.verificationOtp);
    if (!isValidOtp) {
      throw new BadRequestException('Invalid OTP');
    }

    await this.usersService.updateUser(user._id.toString(), {
      isVerified: true,
      // We don't clear OTP here anymore, we clear it in the final steps
      // (completeSignup or resetPassword) to allow 3-step flows to work.
    });

    return { message: 'OTP verified successfully' };
  }

  async completeSignup(data: CompleteSignupPayload) {
    const user = await this.usersService.findById(data.userId);

    if (!user) {
      throw new BadRequestException('User not found');
    }

    if (!user.isVerified) {
      throw new BadRequestException(
        'Email not verified. Please verify OTP first.',
      );
    }

    if (user.password) {
      throw new BadRequestException('User has already completed signup');
    }

    if (data.password !== data.confirmPassword) {
      throw new BadRequestException('Passwords do not match');
    }

    const hashedPassword = await bcrypt.hash(data.password, 10);

    // Update with final fields and clear OTP
    await this.usersService.updateUser(user._id.toString(), {
      phoneNumber: data.phoneNumber,
      gender: data.gender,
      password: hashedPassword,
      verificationOtp: '',
      otpExpiresAt: null,
    });

    const tokens = this.generateTokens(user._id.toString());
    await this.pushRefreshToken(user._id.toString(), tokens.refreshToken);

    const sanitizedUser = {
      id: String(user._id),
      email: user.email,
      firstName: user.firstName,
      lastName: user.lastName,
      phoneNumber: data.phoneNumber,
      gender: data.gender,
    };

    return {
      user: sanitizedUser,
      ...tokens,
    };
  }

  async login(data: LoginPayload) {
    const user = await this.usersService.findByEmail(data.email);

    if (!user) {
      throw new UnauthorizedException('Invalid email');
    }

    if (!user.isVerified) {
      // If user is not verified, we stop the login and tell them to verify.
      // We can also return the userId in the exception if we want the frontend to redirect to OTP page.
      throw new BadRequestException({
        message: 'Email not verified. Please verify your account.',
        userId: user._id.toString(),
        isVerified: false,
      });
    }

    const isMatch = await bcrypt.compare(data.password, user.password);

    if (!isMatch) {
      throw new UnauthorizedException('Invalid password');
    }

    const tokens = this.generateTokens(user._id.toString());

    // ✅ store refresh token
    await this.pushRefreshToken(user._id.toString(), tokens.refreshToken);

    const sanitizedUser = {
      id: String(user._id),
      email: user.email,
      firstName: user.firstName,
      lastName: user.lastName,
      phoneNumber: user.phoneNumber,
      gender: user.gender,
    };

    return {
      user: sanitizedUser,
      ...tokens,
    };
  }

  private generateTokens(userId: string) {
    const accessToken = this.jwtService.sign(
      { id: userId },
      { expiresIn: '15m' }, // short-lived
    );

    const refreshToken = this.jwtService.sign(
      { id: userId, jti: crypto.randomUUID() }, // long-lived & stateful
      { expiresIn: '7d' },
    );

    return { accessToken, refreshToken };
  }

  async refreshToken(refreshToken: string) {
    try {
      const decoded: JwtPayload = this.jwtService.verify(refreshToken);
      const user = (await this.usersService.findById(
        decoded.id,
      )) as User | null;

      if (!user || !user.refreshTokens || user.refreshTokens.length === 0) {
        throw new UnauthorizedException('Access denied');
      }

      // Find the specific token in the user's array
      let matchingTokenObj: { token: string; isRevoked: boolean } | null = null;
      for (const rtObj of user.refreshTokens) {
        const isMatch = await bcrypt.compare(refreshToken, rtObj.token);
        if (isMatch) {
          matchingTokenObj = rtObj;
          break;
        }
      }

      if (!matchingTokenObj) {
        throw new UnauthorizedException('Token not found or invalid');
      }

      if (matchingTokenObj.isRevoked) {
        throw new UnauthorizedException('Token revoked ❌');
      }

      const tokens = this.generateTokens(decoded.id);

      // 🔥 Overwrite old token (rotation) by marking it as revoked
      await this.usersService.revokeRefreshToken(
        decoded.id,
        matchingTokenObj.token,
      );

      // push new token
      await this.pushRefreshToken(decoded.id, tokens.refreshToken);

      return tokens;
    } catch {
      throw new UnauthorizedException('Invalid refresh token');
    }
  }

  private async pushRefreshToken(userId: string, refreshToken: string) {
    const hashed = await bcrypt.hash(refreshToken, 10);
    await this.usersService.pushRefreshToken(userId, hashed);
  }

  async logout(userId: string, refreshToken: string) {
    const user = (await this.usersService.findById(userId)) as User | null;
    if (user && user.refreshTokens) {
      for (const rtObj of user.refreshTokens) {
        if (
          !rtObj.isRevoked &&
          (await bcrypt.compare(refreshToken, rtObj.token))
        ) {
          await this.usersService.revokeRefreshToken(userId, rtObj.token);
          break;
        }
      }
    }
    return { message: 'Logged out successfully' };
  }

  async forgotPassword(data: ForgotPasswordPayload) {
    const user = await this.usersService.findByEmail(data.email);

    if (!user) {
      // For security reasons, we might not want to tell if email exists,
      // but usually for forgot password it's okay.
      throw new BadRequestException('User with this email does not exist');
    }

    if (!user.isVerified) {
      throw new BadRequestException(
        'Email not verified. Please verify your account first.',
      );
    }

    const otp = this.generateOtp();
    const hashedOtp = await bcrypt.hash(otp, 10);
    const otpExpiresAt = new Date(Date.now() + 10 * 60 * 1000); // 10 minutes

    await this.usersService.updateUser(user._id.toString(), {
      verificationOtp: hashedOtp,
      otpExpiresAt,
    });

    await this.transporter.sendMail({
      from: '"Kips App" <awais_arjumand@ragzon.com>',
      to: data.email,
      subject: 'Password Reset OTP',
      text: `Hello! Your password reset OTP is: ${otp}. It expires in 10 minutes.`,
      html: `<b>Hello!</b><br>Your password reset OTP is: <h2>${otp}</h2><br>It expires in 10 minutes.`,
    });

    return {
      message: 'Password reset OTP sent to your email.',
      userId: user._id.toString(),
    };
  }

  async resetPassword(data: ResetPasswordPayload) {
    const user = await this.usersService.findById(data.userId);

    if (!user) {
      throw new BadRequestException('User not found');
    }

    if (user.otpExpiresAt && user.otpExpiresAt < new Date()) {
      throw new BadRequestException('OTP has expired');
    }

    const isValidOtp = await bcrypt.compare(data.otp, user.verificationOtp);
    if (!isValidOtp) {
      throw new BadRequestException('Invalid OTP');
    }

    if (data.newPassword !== data.confirmPassword) {
      throw new BadRequestException('Passwords do not match');
    }

    const hashedPassword = await bcrypt.hash(data.newPassword, 10);

    await this.usersService.updateUser(user._id.toString(), {
      password: hashedPassword,
      verificationOtp: '',
      otpExpiresAt: null,
    });

    return {
      message:
        'Password reset successful. You can now login with your new password.',
    };
  }

  async validateGoogleUser(profile: GoogleProfile) {
    const { googleId, email, firstName, lastName } = profile;

    let user = await this.usersService.findByEmail(email);

    if (!user) {
      // Create new user if doesn't exist
      user = await this.usersService.create({
        email,
        firstName,
        lastName,
        googleId,
        isVerified: true, // Google users are verified
      });
    } else if (!user.googleId) {
      // Link googleId if user exists but was created via signup
      await this.usersService.updateUser(user._id.toString(), {
        googleId,
        isVerified: true,
      });
    }

    const tokens = this.generateTokens(user._id.toString());
    await this.pushRefreshToken(user._id.toString(), tokens.refreshToken);

    return {
      user: {
        id: String(user._id),
        email: user.email,
        firstName: user.firstName,
        lastName: user.lastName,
      },
      ...tokens,
    };
  }
}
