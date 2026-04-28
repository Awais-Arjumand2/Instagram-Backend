import { Body, Controller, Get, Post, UseGuards } from '@nestjs/common';
import { UsersService } from './users.service';
import { User } from './users.schema';
import { JwtAuthGuard } from '../auth/auth.guard';

@Controller('users')
export class UsersController {
  constructor(private readonly usersService: UsersService) {}

  @Post('create')
  @UseGuards(JwtAuthGuard)
  create(@Body() user: Partial<User>) {
    return this.usersService.create(user);
  }
  @Get()
  findAll() {
    return this.usersService.findAll();
  }
}
