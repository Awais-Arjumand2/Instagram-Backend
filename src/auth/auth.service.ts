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
import {
  JwtPayload,
  LoginPayload,
  SignUpPayload,
} from './interfaces/auth-payload.interface';

@Injectable()
export class AuthService {
  constructor(
    private usersService: UsersService,
    private jwtService: JwtService,
  ) {}

  async signup(data: SignUpPayload) {
    if (data.password !== data.confirmPassword) {
      throw new BadRequestException('Passwords do not match');
    }

    const existingUser = await this.usersService.findByEmail(data.email);

    if (existingUser) {
      throw new BadRequestException('User already exists');
    }

    const hashedPassword = await bcrypt.hash(data.password, 10);

    // eslint-disable-next-line @typescript-eslint/no-unused-vars
    const { confirmPassword, ...userData } = data;

    const newUser = await this.usersService.create({
      ...userData,
      password: hashedPassword,
    });

    const tokens = this.generateTokens(newUser._id.toString());
    await this.pushRefreshToken(newUser._id.toString(), tokens.refreshToken);

    const sanitizedUser = {
      id: newUser._id,
      email: newUser.email,
      firstName: newUser.firstName,
      lastName: newUser.lastName,
      phoneNumber: newUser.phoneNumber,
      gender: newUser.gender,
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

    const isMatch = await bcrypt.compare(data.password, user.password);

    if (!isMatch) {
      throw new UnauthorizedException('Invalid password');
    }

    const tokens = this.generateTokens(user._id.toString());

    // ✅ store refresh token
    await this.pushRefreshToken(user._id.toString(), tokens.refreshToken);

    const sanitizedUser = {
      id: user._id,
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
}
