export type Operation = 'add' | 'sub' | 'mul' | 'div'
export type Ciphertext = Readonly<{domain:'int'|'float', keyId:string, ciphertext:string}>
export type SampleCase = 'order-pass' | 'order-balance' | 'order-limit' | 'order-zero' | 'borrow-equal' | 'borrow-excess' | 'borrow-max'
export const cases: readonly SampleCase[]
export interface LocalProvider {
  encryptInt(value:bigint): Ciphertext | Promise<Ciphertext>
  decryptInt(value:Ciphertext): bigint | Promise<bigint>
}
export function connect(options?:{token?:string}): Readonly<{
  health(): Promise<{keyId:string}>
  checkProvider(provider:LocalProvider): Promise<{operation:"add", verified:true}>
  evaluate(op:Operation, left:Ciphertext, right:Ciphertext): Promise<Ciphertext>
}>
export function status(): Promise<{sandbox:string, nativeJobs:boolean, tls:string}>
export function sample<T extends SampleCase = 'order-pass'>(caseId?:T): Promise<{
  mode:'recorded-synthetic', caseId:T, decision:boolean, settled:false, receiptId:string
}>
