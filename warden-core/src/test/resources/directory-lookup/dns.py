import pathlib,socket,struct,sys
root=pathlib.Path(sys.argv[1]);zone=sys.argv[2]
server=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
server.bind(('127.0.0.1',0))
pending=root/'dns-port.next';pending.write_text(str(server.getsockname()[1]));pending.replace(root/'dns-port')
while True:
    data,peer=server.recvfrom(4096)
    if len(data)<12:continue
    index=12;labels=[]
    while index<len(data) and data[index]:
        length=data[index];index+=1
        if length>63 or index+length>len(data):break
        labels.append(data[index:index+length].decode('ascii'));index+=length
    else:
        index+=1
        if index+4>len(data):continue
        kind,record_class=struct.unpack('!HH',data[index:index+4]);question=data[12:index+4]
        name='.'.join(labels).lower()
        print('query '+name+' type='+str(kind),flush=True)
        answer=name.endswith('.'+zone) and kind==1 and record_class==1
        header=data[:2]+struct.pack('!HHHHH',0x8180,1,int(answer),0,0)
        record=b'\xc0\x0c'+struct.pack('!HHIH',1,1,0,4)+socket.inet_aton('192.0.2.37') if answer else b''
        server.sendto(header+question+record,peer)
