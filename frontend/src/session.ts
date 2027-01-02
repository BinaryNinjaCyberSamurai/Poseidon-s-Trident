import { createContext, useContext } from 'react';
import type { Session, User } from './types';

export interface SessionTools {
  session: Session;
  user: User;
  isAdmin: boolean;
  refresh: () => Promise<void>;
}

export const SessionContext = createContext<SessionTools | null>(null);

export function useSession(): SessionTools {
  const tools = useContext(SessionContext);
  if (!tools) throw new Error('This page needs someone to be signed in.');
  return tools;
}
