import { Injectable } from '@nestjs/common';
import { InjectModel } from '@nestjs/mongoose';
import { Model } from 'mongoose';
import { User } from './users.schema';

@Injectable()
export class UsersService {
  constructor(@InjectModel(User.name) private userModel: Model<User>) {}

  async findAll() {
    return this.userModel.find();
  }

  async findByEmail(email: string) {
    return this.userModel.findOne({ email });
  }

  async create(user: Partial<User>) {
    const newUser = new this.userModel(user);
    return newUser.save();
  }

  async findById(id: string) {
    return this.userModel.findById(id);
  }

  async updateUser(id: string, updateData: Partial<User>) {
    return this.userModel
      .findByIdAndUpdate(id, updateData, { new: true })
      .exec();
  }

  async pushRefreshToken(userId: string, hashedToken: string) {
    return this.userModel
      .findByIdAndUpdate(
        userId,
        {
          $push: { refreshTokens: { token: hashedToken, isRevoked: false } },
        },
        { new: true },
      )
      .exec();
  }

  async revokeRefreshToken(userId: string, hashedToken: string) {
    return this.userModel
      .findOneAndUpdate(
        { _id: userId, 'refreshTokens.token': hashedToken },
        {
          $set: { 'refreshTokens.$.isRevoked': true },
        },
        { new: true },
      )
      .exec();
  }
}
