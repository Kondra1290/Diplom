import { Controller, Get, Req, Res } from '@nestjs/common';
import type { Request, Response } from 'express';

import {
  CSRF_COOKIE_NAME,
  createCsrfToken,
  readCsrfCookie,
} from './csrf-protection';

@Controller()
export class CsrfController {
  @Get('csrf-token')
  issueToken(
    @Req() request: Request,
    @Res({ passthrough: true }) response: Response,
  ): { csrfToken: string } {
    const csrfToken =
      readCsrfCookie(request.headers.cookie) ?? createCsrfToken();

    response.cookie(CSRF_COOKIE_NAME, csrfToken, {
      httpOnly: true,
      secure: true,
      sameSite: 'strict',
      path: '/',
      maxAge: 8 * 60 * 60 * 1000,
    });
    response.setHeader('Cache-Control', 'no-store, max-age=0');
    response.setHeader('Pragma', 'no-cache');

    return { csrfToken };
  }
}
