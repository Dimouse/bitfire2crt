import sys, pickle, time, os; sys.path.insert(0,os.path.dirname(os.path.abspath(__file__)))
import bitfire as BF, conv
which=sys.argv[1]
out='/home/claude/out/final2/'; os.makedirs(out,exist_ok=True)
if which in ('nrp','nrpdm'):
    P='/home/claude/in/nrp/'
    files=pickle.load(open('/home/claude/work/nrp_files.pkl','rb'))
    r=BF.emulate_boot(P+'round1.d64'); a=BF.analyse_bitfire(r)
    r2=P+('round2_digimax.d64' if which=='nrpdm' else 'round2.d64')
    fbs=[(0xf0,files[P+'round1.d64']),(0xf1,files[r2]),(0xf2,files[P+'round3.d64'])]
    logic=BF.find_disk_logic(fbs,bytes(r.boot_ram[0x200:0x400]),a['prof']); print(logic,flush=True)
    name='Performers - Next Round%s'%(' (DigiMAX)' if which=='nrpdm' else ''); boot=P+'round1.d64'
    NF=int(os.environ.get('NRP_FRAMES','640'))
    import replay as RP; logic['gate']=dict(RP.NRP['gate']); logic['load_gates']=[dict(x) for x in RP.NRP.get('load_gates',[])]; logic['wait_gates']=[dict(x) for x in RP.NRP.get('wait_gates',[])]
    REC=os.environ.get('NRP_REC')   # recording of the turn-disk part (vrecord.py): fast loader + replay v2
    if REC: logic['replay']={'frames':pickle.load(open(REC,'rb'))[:RP.NRP['loop'][1]],'loop':RP.NRP['loop']}; logic['reloads']=dict(RP.NRP.get('reloads',{}))
    elif NF: logic['replay']={'trace':'/home/claude/work/nr_trace.pkl','frames':NF}
elif which=='1337':
    boot='/home/claude/in/demo/fairlight-1337-58679b69-a.d64'
    r=BF.emulate_boot(boot); a=BF.analyse_bitfire(r)
    H={s:pickle.load(open('/home/claude/work/harvest_%s.pkl'%s,'rb')) for s in 'abc'}
    fbs=[(0xf0+i,[(H[s][j][0],H[s][j][1][:H[s][j][2]]) for j in range(len(H[s]))]) for i,s in enumerate('abc')]
    logic=BF.find_disk_logic(fbs,bytes(r.boot_ram[0x200:0x400]),a['prof']); print(logic,flush=True); name='Fairlight - 1337'
elif which=='nl':
    P='/home/claude/in/nl/'; boot=P+'image1.d64'
    r=BF.emulate_boot(boot); a=BF.analyse_bitfire(r)
    sides=[]
    for i in range(1,5):
        b=BF.bitfire_dir(BF.D64(P+'image%d.d64'%i)); sides.append((b[0],P+'image%d.d64'%i,b[1]))
    files=pickle.load(open('/home/claude/work/nl_files.pkl','rb'))
    fbs=[(sid,files[p]) for sid,p,_ in sides]
    r=BF.emulate_boot(boot); a=BF.analyse_bitfire(r)
    logic=BF.find_disk_logic(fbs,bytes(r.boot_ram[0x200:0x400]),a['prof']); print(logic,flush=True)
    name='Performers - Next Level'
fn=out+name+' [EasyFlash].crt'
import fastload
B=fastload if os.environ.get('NRP_REC') and which in ('nrp','nrpdm') else conv
rom,used=B.build(fn,a,fbs,name.upper()[:31],logic)
print('built',fn,logic.get('replay_info'),flush=True)
t=time.time(); print(B.verify(rom,a,BF.emulate_boot(boot),fbs,logic=logic), round(time.time()-t), flush=True)
