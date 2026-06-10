import { NextRequest, NextResponse } from 'next/server';
import { NidClient, generatePKCE, TokenSet, UserInfo } from '@nofinite/nid-node';
import { cookies } from 'next/headers';

export function handleAuth(client: NidClient, options?: { baseUrl?: string }) {
  return async function(req: NextRequest, { params }: { params: { nofinite?: string | string[] } }) {
    let action = '';
    if (Array.isArray(params.nofinite)) {
      action = params.nofinite[0] || '';
    } else if (typeof params.nofinite === 'string') {
      action = params.nofinite;
    }

    const baseUrl = options?.baseUrl || process.env.NEXT_PUBLIC_BASE_URL || req.nextUrl.origin;

    if (action === 'login') {
      const pkce = generatePKCE();
      (await cookies()).set('pkce_verifier', pkce.verifier, {
        httpOnly: true,
        secure: process.env.NODE_ENV === 'production',
        path: '/'
      });

      const url = client.getAuthUrl({ 
        state: 'random_state',
        codeChallenge: pkce.challenge,
        codeChallengeMethod: 'S256'
      });
      return NextResponse.redirect(url);
    }

    if (action === 'callback') {
      const searchParams = req.nextUrl.searchParams;
      const code = searchParams.get('code');
      const verifier = (await cookies()).get('pkce_verifier')?.value;
      
      if (!code) {
        return NextResponse.json({ error: 'Missing code parameter' }, { status: 400 });
      }

      try {
        const tokenSet = await client.exchangeCode(code, verifier);
        const userInfo = await client.getUserInfo(tokenSet.access_token);
        
        // Save session in cookie (In production, you would encrypt this session payload)
        const sessionPayload = {
          user: userInfo,
          tokens: tokenSet
        };
        
        (await cookies()).set('nid_session', JSON.stringify(sessionPayload), {
          httpOnly: true,
          secure: process.env.NODE_ENV === 'production',
          maxAge: tokenSet.expires_in || 3600,
          path: '/'
        });

        // Delete the PKCE verifier cookie since it's no longer needed
        (await cookies()).delete('pkce_verifier');

        return NextResponse.redirect(`${baseUrl}/`);
      } catch (err: any) {
        return NextResponse.json({ error: 'Failed to exchange code: ' + (err as Error).message }, { status: 500 });
      }
    }

    if (action === 'logout') {
      const redirectUrl = client.getLogoutUrl({ postLogoutRedirectUri: baseUrl });
      (await cookies()).delete('nid_session');
      return NextResponse.redirect(redirectUrl);
    }

    return NextResponse.json({ error: 'Invalid action' }, { status: 400 });
  };
}
