"""Exercise hash-bound live replay on compiled PE fixtures without executing them."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import struct
import time
import uuid


SOURCE='''__declspec(dllexport) volatile unsigned long long replay_counter = 7;
__declspec(dllexport) unsigned long long branch_counter(unsigned long long x) {
    replay_counter += 1;
    if (x == 0) {
        replay_counter += 2;
        replay_counter += 5;
    } else {
        replay_counter += 3;
    }
    return replay_counter;
}
__declspec(dllexport) unsigned long long read_address(volatile unsigned long long *p) {
    replay_counter += 1;
    return *p;
}
typedef unsigned long long (*dispatch_fn)(void);
__declspec(dllexport) unsigned long long dispatch_a(void) { replay_counter += 7; return replay_counter; }
__declspec(dllexport) unsigned long long dispatch_b(void) { replay_counter += 3; return replay_counter; }
__declspec(dllexport) unsigned long long dispatch_counter(dispatch_fn target) {
    replay_counter += 1;
    return target();
}
__declspec(dllexport) unsigned long long two_stops(unsigned long long x, unsigned long long y) {
    replay_counter += 1;
    if (x == 0) { replay_counter += 2; replay_counter += 5; }
    else { replay_counter += 3; }
    if (y == 0) { replay_counter += 11; replay_counter += 13; }
    else { replay_counter += 17; }
    return replay_counter;
}
__declspec(dllexport) unsigned long long repeated_branch(unsigned long long x) {
    replay_counter += 1;
    for (volatile unsigned long long i = 0; i < 2; i = i + 1) {
        if (((x >> i) & 1) == 0) { replay_counter += 2; replay_counter += 5; }
        else { replay_counter += 3; }
    }
    return replay_counter;
}
'''


def wait_document(process,path,predicate,timeout=60):
    deadline=time.monotonic()+timeout
    while time.monotonic()<deadline:
        if path.exists():
            try:
                raw=path.read_bytes();document=json.loads(raw)
                if predicate(document):return raw,document
            except (json.JSONDecodeError,PermissionError):pass
        if process.poll() is not None:
            raise AssertionError(f'CLI ended with {process.returncode} before expected frontier: {path}')
        time.sleep(0.02)
    raise TimeoutError(str(path))


def publish(path,request):
    pending=path.with_suffix('.pending.json');pending.write_text(json.dumps(request))
    pending.replace(path)


def constant(document,name):
    expression=document['registers'][name]
    nodes={n['id']:n for n in expression['nodes']};root=nodes[expression['root']]
    assert expression['exact'] and not expression['inputs'] and root['op']=='constant'
    return int(root['value'],0)


def expression_shape(expression):
    if not expression.get('exact'):return expression
    nodes={n['id']:n for n in expression['nodes']}
    origins={i['id']:{k:v for k,v in i.items() if k not in ('id','name')} for i in expression['inputs']}
    memo={}
    def visit(key):
        if key not in memo:
            node=nodes[key];out={k:v for k,v in node.items() if k not in ('id','args','name')}
            out['args']=[visit(child) for child in node['args']]
            if node['op']=='input':out['origin']=origins[key]
            memo[key]=out
        return memo[key]
    return visit(expression['root'])


def run_case(cli,binary,directory,symbol,kind,take=None,native_successor=False):
    directory.mkdir();frontier=directory/'frontier.json';control=directory/'control.json'
    command=[str(cli),'vmeval',str(binary),symbol,'--set=rsp=7ffe0008','--chain=64',
             '--frontier-json='+str(frontier),'--resume-file='+str(control)]
    with (directory/'stdout.log').open('w') as stdout,(directory/'stderr.log').open('w') as stderr:
        process=subprocess.Popen(command,stdout=stdout,stderr=stderr,
            creationflags=getattr(subprocess,'CREATE_NO_WINDOW',0))
        try:
            raw,stopped=wait_document(process,frontier,lambda d:d.get('resume_generation')==1)
            assert stopped['stop']==('data branch' if kind=='branch' else 'unknown')
            assert len(stopped['walk'])==1
            counter=next(e['address'] for e in stopped['memory_accesses'] if e.get('kind')=='write')
            instruction=stopped.get('branch_address')
            if instruction is None:instruction=int(re.search(r' at (0x[0-9a-f]+)',stopped['detail'])[1],16)
            request=dict(schema='taroo.vmeval.resume.v1',frontier_sha256=hashlib.sha256(raw).hexdigest(),
                         generation=1,kind=kind,instruction=hex(instruction))
            if kind=='branch' and native_successor:
                targets=stopped['branch_successors']
                assert len(targets)==2 and all(isinstance(t,int) for t in targets) and targets[0]!=targets[1]
                request['successor']=hex(targets[0 if take else 1])
            elif kind=='branch':request['take']=take
            else:request['target']=hex(counter)
            # A stale request must not advance, mutate, or republish this frontier.
            publish(control,dict(request,frontier_sha256='0'*64))
            time.sleep(0.25)
            assert process.poll() is None and frontier.read_bytes()==raw
            publish(control,request)
            _,finished=wait_document(process,frontier,lambda d:d['stop']=='returned')
            assert process.wait(timeout=10)==0
            assert len(finished['walk'])==1 and len(finished['guards'])==1
            assert constant(finished,'rsp')==0x7ffe0010
            writes=[e for e in finished['memory_accesses'] if e.get('kind')=='write' and e['address']==counter]
            value=constant(finished,'rax')
            if kind=='branch':
                assert value in (11,15)
                assert len(writes)==(2 if value==11 else 3)
            else:assert value==8 and len(writes)==1
            # The resumed run must agree with a fresh one-shot evaluation under
            # the same explicit choice, including every State field and access.
            reference_path=directory/'reference.json'
            choice=(f'--branch-to={instruction:x}:{int(request["successor"],16):x}' if native_successor else
                    f'--take-at={instruction:x}:{int(take)}' if kind=='branch' else
                    f'--memory-at={instruction:x}:{counter:x}')
            reference_command=command[:-2]+['--frontier-json='+str(reference_path),choice]
            with (directory/'reference.log').open('w') as log:
                subprocess.run(reference_command,stdout=log,stderr=subprocess.STDOUT,check=True,timeout=60)
            reference=json.loads(reference_path.read_text())
            assert reference['stop']==finished['stop']
            assert reference['memory_accesses']==finished['memory_accesses']
            assert set(reference['registers'])==set(finished['registers'])
            assert all(expression_shape(reference['registers'][name])==expression_shape(finished['registers'][name])
                       for name in reference['registers'])
            assert [expression_shape(g) for g in reference['guards']]==[expression_shape(g) for g in finished['guards']]
            print(symbol,kind,take,'native successor',native_successor,'RAX',value,'counter writes',len(writes),'verified',flush=True)
            return value
        finally:
            if process.poll() is None:
                process.terminate();process.wait(timeout=10)


def run_two_stops(cli,binary,directory):
    directory.mkdir();frontier=directory/'frontier.json';control=directory/'control.json'
    command=[str(cli),'vmeval',str(binary),'two_stops','--set=rsp=7ffe0008','--chain=64',
             '--frontier-json='+str(frontier),'--resume-file='+str(control)]
    with (directory/'stdout.log').open('w') as stdout,(directory/'stderr.log').open('w') as stderr:
        process=subprocess.Popen(command,stdout=stdout,stderr=stderr,
            creationflags=getattr(subprocess,'CREATE_NO_WINDOW',0))
        try:
            choices=[]
            for generation,take in ((1,False),(2,True)):
                raw,stopped=wait_document(process,frontier,lambda d:d.get('resume_generation')==generation)
                assert stopped['stop']=='data branch' and len(stopped['guards'])==generation-1
                pc=stopped['branch_address'];target=stopped['branch_successors'][0 if take else 1]
                assert isinstance(target,int)
                choices.append(f'--branch-to={pc:x}:{target:x}')
                publish(control,dict(schema='taroo.vmeval.resume.v1',frontier_sha256=hashlib.sha256(raw).hexdigest(),
                    generation=generation,kind='branch',instruction=hex(pc),successor=hex(target)))
            _,finished=wait_document(process,frontier,lambda d:d['stop']=='returned')
            assert process.wait(timeout=10)==0
            assert len(finished['walk'])==1 and len(finished['guards'])==2
            reference_path=directory/'reference.json'
            with (directory/'reference.log').open('w') as log:
                subprocess.run(command[:-2]+['--frontier-json='+str(reference_path),*choices],
                    stdout=log,stderr=subprocess.STDOUT,check=True,timeout=60)
            reference=json.loads(reference_path.read_text())
            assert reference['memory_accesses']==finished['memory_accesses']
            assert all(expression_shape(reference['registers'][name])==expression_shape(finished['registers'][name])
                       for name in reference['registers'])
            assert [expression_shape(g) for g in reference['guards']]==[expression_shape(g) for g in finished['guards']]
            assert constant(finished,'rax') in (28,32,35,39)
            print('two_stops verified: two successive resumes preserve choices and roll back partial records',flush=True)
        finally:
            if process.poll() is None:process.terminate();process.wait(timeout=10)


def run_repeated_branch(cli,binary,directory):
    directory.mkdir();frontier=directory/'frontier.json';control=directory/'control.json'
    command=[str(cli),'vmeval',str(binary),'repeated_branch','--set=rsp=7ffe0008','--chain=64',
             '--frontier-json='+str(frontier),'--resume-file='+str(control)]
    with (directory/'stdout.log').open('w') as stdout,(directory/'stderr.log').open('w') as stderr:
        process=subprocess.Popen(command,stdout=stdout,stderr=stderr,
            creationflags=getattr(subprocess,'CREATE_NO_WINDOW',0))
        try:
            original_pc=None
            for generation,take in ((1,False),(2,True)):
                raw,stopped=wait_document(process,frontier,lambda d:d.get('resume_generation')==generation)
                assert stopped['stop']=='data branch' and stopped['branch_visit']==generation
                pc=stopped['branch_address']
                if original_pc is None:original_pc=pc
                assert pc==original_pc,'Fixture must revisit the same native conditional'
                request=dict(schema='taroo.vmeval.resume.v1',frontier_sha256=hashlib.sha256(raw).hexdigest(),
                    generation=generation,kind='branch',instruction=hex(pc),visit=generation,
                    successor=hex(stopped['branch_successors'][0 if take else 1]))
                if generation==1:
                    publish(control,dict(request,visit=2));time.sleep(0.25)
                    assert process.poll() is None and frontier.read_bytes()==raw
                publish(control,request)
            _,finished=wait_document(process,frontier,lambda d:d['stop']=='returned')
            assert process.wait(timeout=10)==0 and constant(finished,'rax')==18
            assert len(finished['guards'])==2 and len(finished['walk'])==1
            assert [e['visit'] for e in finished['resumed_branch_visits']]==[1,2]
            assert all(e['instruction']==original_pc and e['walk_index']==0 for e in finished['resumed_branch_visits'])
            reference_path=directory/'reference.json'
            with (directory/'reference.log').open('w') as log:
                subprocess.run(command[:-2]+['--frontier-json='+str(reference_path),'--take=01'],
                    stdout=log,stderr=subprocess.STDOUT,check=True,timeout=60)
            reference=json.loads(reference_path.read_text())
            assert reference['memory_accesses']==finished['memory_accesses']
            assert all(expression_shape(reference['registers'][name])==expression_shape(finished['registers'][name])
                       for name in reference['registers'])
            assert [expression_shape(g) for g in reference['guards']]==[expression_shape(g) for g in finished['guards']]
            print('repeated_branch verified: opposite outcomes at visits1/2 of one PC; wrong visit rejected',flush=True)
        finally:
            if process.poll() is None:process.terminate();process.wait(timeout=10)


def export_address(binary,name):
    data=binary.read_bytes();pe=struct.unpack_from('<I',data,0x3c)[0]
    assert data[pe:pe+4]==b'PE\0\0'
    sections=struct.unpack_from('<H',data,pe+6)[0];optional=pe+24
    assert struct.unpack_from('<H',data,optional)[0]==0x20b
    base=struct.unpack_from('<Q',data,optional+24)[0]
    table=optional+struct.unpack_from('<H',data,pe+20)[0]
    def offset(rva):
        for index in range(sections):
            virtual_size,va,raw_size,raw=struct.unpack_from('<IIII',data,table+index*40+8)
            if va<=rva<va+max(virtual_size,raw_size):return raw+rva-va
        raise AssertionError('Fixture RVA outside sections')
    directory=offset(struct.unpack_from('<I',data,optional+112)[0])
    count,functions,names,ordinals=struct.unpack_from('<IIII',data,directory+24)
    for index in range(count):
        start=offset(struct.unpack_from('<I',data,offset(names)+4*index)[0])
        if data[start:data.index(0,start)].decode()==name:
            ordinal=struct.unpack_from('<H',data,offset(ordinals)+2*index)[0]
            return base+struct.unpack_from('<I',data,offset(functions)+4*ordinal)[0]
    raise AssertionError('Missing fixture export '+name)


def run_dispatch(cli,binary,directory,target_name,expected):
    directory.mkdir();frontier=directory/'frontier.json';control=directory/'control.json'
    command=[str(cli),'vmeval',str(binary),'dispatch_counter','--set=rsp=7ffe0008','--chain=64',
        '--frontier-json='+str(frontier),'--resume-file='+str(control)]
    with (directory/'stdout.log').open('w') as stdout,(directory/'stderr.log').open('w') as stderr:
        process=subprocess.Popen(command,stdout=stdout,stderr=stderr,creationflags=getattr(subprocess,'CREATE_NO_WINDOW',0))
        try:
            raw,stopped=wait_document(process,frontier,lambda d:d.get('resume_generation')==1)
            assert stopped['stop']=='unknown' and stopped['unresolved_target']['exact']
            pc=stopped['dispatch_address'];target=export_address(binary,target_name)
            request=dict(schema='taroo.vmeval.resume.v1',frontier_sha256=hashlib.sha256(raw).hexdigest(),
                generation=1,kind='dispatch',instruction=hex(pc),target=hex(target))
            publish(control,dict(request,instruction=hex(pc+1)));time.sleep(0.25)
            assert process.poll() is None and frontier.read_bytes()==raw
            publish(control,request)
            _,finished=wait_document(process,frontier,lambda d:d['stop']=='returned')
            assert process.wait(timeout=10)==0 and len(finished['walk'])==2
            assert constant(finished,'rax')==expected and len(finished['guards'])==1
            reference_path=directory/'reference.json'
            with (directory/'reference.log').open('w') as log:
                subprocess.run(command[:-2]+['--frontier-json='+str(reference_path),f'--dispatch-at={pc:x}:{target:x}'],
                    stdout=log,stderr=subprocess.STDOUT,check=True,timeout=60)
            reference=json.loads(reference_path.read_text())
            assert reference['memory_accesses']==finished['memory_accesses']
            assert all(expression_shape(reference['registers'][name])==expression_shape(finished['registers'][name])
                       for name in reference['registers'])
            assert [expression_shape(g) for g in reference['guards']]==[expression_shape(g) for g in finished['guards']]
            print('dispatch replay verified:',target_name,'RAX',expected,flush=True)
        finally:
            if process.poll() is None:process.terminate();process.wait(timeout=10)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('taroo','clang','work'):parser.add_argument('--'+name,type=Path,required=True)
    args=parser.parse_args();root=args.work.resolve()/uuid.uuid4().hex[:12];root.mkdir(parents=True)
    source=root/'fixture.c';source.write_text(SOURCE);binary=root/'fixture.dll'
    subprocess.run([str(args.clang.resolve()),'--target=x86_64-pc-windows-msvc','-O1','-nostdlib',
                    '-fno-stack-protector','-shared','-fuse-ld=lld','-Wl,-noentry',str(source),'-o',str(binary)],check=True)
    cli=args.taroo.resolve()
    values={run_case(cli,binary,root/('branch-'+str(take)),'branch_counter','branch',take) for take in (False,True)}
    assert values=={11,15}
    native_values={run_case(cli,binary,root/('successor-'+str(take)),'branch_counter','branch',take,True)
                   for take in (False,True)}
    assert native_values=={11,15}
    run_case(cli,binary,root/'memory','read_address','memory')
    run_two_stops(cli,binary,root/'two-stops')
    run_repeated_branch(cli,binary,root/'repeated-branch')
    run_dispatch(cli,binary,root/'dispatch-a','dispatch_a',15)
    run_dispatch(cli,binary,root/'dispatch-b','dispatch_b',11)
    print('All live replay fixtures passed; stale requests rejected; State, globals, guards and traces preserved')


if __name__=='__main__':main()
