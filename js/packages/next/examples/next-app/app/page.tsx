import { getAuthSession } from '@nofinite/nid-nextjs';
import Link from 'next/link';

export default async function Home() {
  const session = await getAuthSession();

  return (
    <main style={{ padding: '2rem', fontFamily: 'sans-serif' }}>
      <h1>Next.js Nofinite Example</h1>
      
      {!session ? (
        <Link href="/api/auth/login" style={{ padding: '10px', background: '#0070f3', color: 'white', textDecoration: 'none', borderRadius: '5px' }}>
          Login with Nofinite
        </Link>
      ) : (
        <div>
          <h2>Welcome, {session.user.name || session.user.email}</h2>
          <pre style={{ background: '#eee', padding: '1rem', overflowX: 'auto' }}>
            {JSON.stringify(session.user, null, 2)}
          </pre>
          <br />
          <Link href="/api/auth/logout" style={{ padding: '10px', background: '#e00', color: 'white', textDecoration: 'none', borderRadius: '5px' }}>
            Logout
          </Link>
        </div>
      )}
    </main>
  );
}
