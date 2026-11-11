import {act,render,screen} from '@testing-library/react';
import {afterEach,expect,it,vi} from 'vitest';
import {api,hasAccessToken,setAccessToken,useRemote} from './api';

afterEach(()=>{setAccessToken(null);vi.useRealTimers();vi.unstubAllGlobals();});

it('expires memory-only authorization without retaining the bearer',async()=>{
  vi.useFakeTimers();setAccessToken('fixture-access',1);expect(hasAccessToken()).toBe(true);
  vi.advanceTimersByTime(1000);expect(hasAccessToken()).toBe(false);
  const fetcher=vi.fn().mockResolvedValue({ok:true,json:async()=>({})});vi.stubGlobal('fetch',fetcher);
  await api('/test','demo-operator');expect(fetcher.mock.calls[0][1].headers.Authorization).toBe('Bearer demo-operator');
});

it('clears protected cached data when the local authentication changes',async()=>{
  const fetcher=vi.fn().mockResolvedValueOnce({ok:true,json:async()=>({name:'Authorized fixture'})}).mockResolvedValue({ok:false,status:401,json:async()=>({error:{message:'Sign in required'}})});vi.stubGlobal('fetch',fetcher);
  function Protected(){const result=useRemote<{name:string}>('/protected','demo-operator');return <div>{result.data?.name??result.error?.message??'Loading'}</div>;}
  render(<Protected/>);await screen.findByText('Authorized fixture');
  act(()=>window.dispatchEvent(new Event('auth-updated')));
  await screen.findByText('Sign in required');expect(screen.queryByText('Authorized fixture')).not.toBeInTheDocument();
});