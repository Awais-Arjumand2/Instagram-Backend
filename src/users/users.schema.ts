import { Prop, Schema, SchemaFactory } from '@nestjs/mongoose';
import { Document } from 'mongoose';

export type UserDocument = User & Document;

@Schema()
export class User {
  @Prop()
  firstName: string;

  @Prop()
  lastName: string;

  @Prop()
  phoneNumber: string;

  @Prop()
  gender: string;

  @Prop()
  email: string;

  @Prop()
  password: string;

  @Prop({ default: false })
  isVerified: boolean;

  @Prop()
  verificationOtp: string;

  @Prop()
  otpExpiresAt: Date;

  @Prop({
    type: [
      {
        token: String,
        isRevoked: { type: Boolean, default: false },
        createdAt: { type: Date, default: Date.now },
      },
    ],
    default: [],
  })
  refreshTokens: { token: string; isRevoked: boolean; createdAt: Date }[];

  @Prop()
  googleId: string;
}

export const UserSchema = SchemaFactory.createForClass(User);
