import { CanActivate, ExecutionContext, ForbiddenException, Injectable } from '@nestjs/common';
import { timingSafeEqual } from 'crypto';

/** The bits of an HTTP request the guard looks at (Express's Request has them). */
export interface HttpRequest {
  method: string;
  headers: { authorization?: string };
}

/** ARGUS_READONLY=true: a public demo. Anyone can look; only a request with the admin token can change anything. */
export const READONLY = process.env.ARGUS_READONLY === 'true';

export function isAdmin(req: Pick<HttpRequest, 'headers'>, token = process.env.ARGUS_ADMIN_TOKEN): boolean {
  const header = req.headers.authorization;
  if (!token || !header?.startsWith('Bearer ')) return false;
  const given = Buffer.from(header.slice(7));
  const want = Buffer.from(token);
  return given.length === want.length && timingSafeEqual(given, want);
}

/** True when this request may change state or trigger work. */
export function canWrite(req: Pick<HttpRequest, 'headers'>, readonly = READONLY): boolean {
  return !readonly || isAdmin(req);
}

@Injectable()
export class ReadonlyGuard implements CanActivate {
  canActivate(ctx: ExecutionContext): boolean {
    const req = ctx.switchToHttp().getRequest<HttpRequest>();
    if (['GET', 'HEAD', 'OPTIONS'].includes(req.method) || canWrite(req)) return true;
    throw new ForbiddenException('Argus is running as a read-only demo');
  }
}
