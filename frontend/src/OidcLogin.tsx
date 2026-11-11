import {LogIn,LogOut} from 'lucide-react';
import {useEffect,useState} from 'react';
import {hasAccessToken,setAccessToken,useRemote} from './api';

interface Configuration{mode:string;client_id:string;authorization_endpoint:string;token_endpoint:string;scope:string}
const storage='expense-pkce-transaction';
const encode=(bytes:Uint8Array)=>btoa(String.fromCharCode(...bytes)).replaceAll('+','-').replaceAll('/','_').replaceAll('=','');

export function OidcLogin(){
  const config=useRemote<Configuration>('/api/v1/auth/config','demo-operator');
  const [signedIn,setSignedIn]=useState(hasAccessToken);const [error,setError]=useState('');const [busy,setBusy]=useState(false);
  useEffect(()=>{const refresh=()=>setSignedIn(hasAccessToken());window.addEventListener('auth-updated',refresh);return()=>window.removeEventListener('auth-updated',refresh);},[]);
  useEffect(()=>{
    if(config.data)document.body.classList.toggle('oidc-mode',config.data.mode==='oidc');
    if(config.data?.mode!=='oidc')return;
    const url=new URL(location.href);if(!url.searchParams.has('code'))return;
    const code=url.searchParams.get('code');const raw=sessionStorage.getItem(storage);sessionStorage.removeItem(storage);
    let active=true;setBusy(true);
    async function exchange(){
      try{
        const transaction=JSON.parse(raw??'null');
        if(!transaction||transaction.state!==url.searchParams.get('state')||Date.now()-transaction.created>300000)throw new Error('The sign-in transaction is invalid or expired. Start a new sign-in.');
        const response=await fetch(config.data!.token_endpoint,{method:'POST',headers:{'Content-Type':'application/x-www-form-urlencoded'},body:new URLSearchParams({grant_type:'authorization_code',client_id:config.data!.client_id,code:code!,code_verifier:transaction.verifier,redirect_uri:transaction.redirect})});
        if(!response.ok)throw new Error('The identity provider rejected this sign-in transaction.');
        const token=await response.json();setAccessToken(token.access_token,token.expires_in);if(active)setSignedIn(true);
        history.replaceState({},'', '/');window.dispatchEvent(new PopStateEvent('popstate'));window.dispatchEvent(new Event('auth-updated'));
      }catch(error){if(active)setError((error as Error).message);}finally{if(active)setBusy(false);}
    }
    void exchange();return()=>{active=false;};
  },[config.data]);
  async function signIn(){
    if(!config.data)return;setBusy(true);setError('');
    try{
      const verifier=encode(crypto.getRandomValues(new Uint8Array(32)));const state=encode(crypto.getRandomValues(new Uint8Array(24)));
      const challenge=encode(new Uint8Array(await crypto.subtle.digest('SHA-256',new TextEncoder().encode(verifier))));
      const redirect=location.origin+'/auth/callback';sessionStorage.setItem(storage,JSON.stringify({verifier,state,redirect,created:Date.now()}));
      const url=new URL(config.data.authorization_endpoint);for(const [name,value] of Object.entries({client_id:config.data.client_id,response_type:'code',redirect_uri:redirect,scope:config.data.scope,state,code_challenge:challenge,code_challenge_method:'S256',prompt:'login'}))url.searchParams.set(name,value);
      location.assign(url);
    }catch(error){setError((error as Error).message);setBusy(false);}
  }
  if(config.data?.mode!=='oidc')return null;
  return <div className="oidc-control"><button className="secondary" disabled={busy} onClick={()=>{if(signedIn){setAccessToken(null);setSignedIn(false);window.dispatchEvent(new Event('auth-updated'));}else void signIn();}}>{signedIn?<LogOut size={15}/>:<LogIn size={15}/>} {busy?'Signing in':signedIn?'Sign out':'Sign in'}</button>{error&&<span role="alert">{error}</span>}</div>;
}