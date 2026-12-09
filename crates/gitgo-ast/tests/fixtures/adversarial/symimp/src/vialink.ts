// stripe
import { pay } from './ext/client';
export const g = (id: string) => pay.paymentIntents.retrieve(id);
