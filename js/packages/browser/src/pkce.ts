function dec2hex(dec: number): string {
    return ('0' + dec.toString(16)).substr(-2);
}

function base64urlencode(a: ArrayBuffer): string {
    return btoa(String.fromCharCode.apply(null, new Uint8Array(a) as unknown as number[]))
        .replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

export function generateCodeVerifier(): string {
    const array = new Uint32Array(56 / 2);
    window.crypto.getRandomValues(array);
    return Array.from(array, dec2hex).join('');
}

export async function generateCodeChallenge(verifier: string): Promise<string> {
    const encoder = new TextEncoder();
    const data = encoder.encode(verifier);
    const hash = await window.crypto.subtle.digest('SHA-256', data);
    return base64urlencode(hash);
}
