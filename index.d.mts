export type Operation = 'add' | 'sub' | 'mul' | 'div'
export type Ciphertext = Readonly<{domain:'int'|'float', keyId:string, ciphertext:string}>
export function connect(options?:{token?:string}): Readonly<{
  health(): Promise<{keyId:string}>
  evaluate(op:Operation, left:Ciphertext, right:Ciphertext): Promise<Ciphertext>
}>
export function status(): Promise<{sandbox:string, nativeJobs:boolean, tls:string}>
export function sample(): Promise<{
  mode:'recorded-synthetic', caseId:'order-pass', decision:boolean, settled:false, receiptId:string
}>
