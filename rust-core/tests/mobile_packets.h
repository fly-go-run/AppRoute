#pragma once
// Short isolated raw TUN test. Real loopback peers, no device routing changes.
// Apple uses the batch bridge. Android uses a nonblocking datagram fd.
#include "approute_rust.h"
#include <arpa/inet.h>
#include <assert.h>
#include <fcntl.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>
#ifdef __APPLE__
#include <mach/mach.h>
static ArTun *tun;
#else
static int pairfd[2];
static ArAttached *tun;
#endif
enum { WIDTH=256, PAYLOAD=1200 };
static ArCore *core;
static uint8_t reply[4096];
static int peers[WIDTH], listener, udp;
static uint32_t next_seq[WIDTH];
static uint16_t tcp_port, udp_port;
static int server(int type,uint16_t *port) {
    int fd=socket(AF_INET,type,0);
    struct sockaddr_in addr={.sin_family=AF_INET,.sin_addr.s_addr=htonl(INADDR_LOOPBACK)};
    socklen_t n=sizeof(addr);
    assert(fd>=0 && !bind(fd,(void*)&addr,n) && !getsockname(fd,(void*)&addr,&n));
    *port=ntohs(addr.sin_port);
    return fd;
}
static void put16(uint8_t *p,uint16_t n){p[0]=n>>8; p[1]=n;}
static void put32(uint8_t *p,uint32_t n){put16(p,n>>16); put16(p+2,n);}
static uint16_t get16(const uint8_t *p){return p[0]*256+p[1];}
static uint16_t checksum(const uint8_t *p,int len,unsigned sum) {
    while(len>=2){sum+=get16(p);len-=2;p+=2;}
    if(len) sum+=p[0]*256;
    while(sum>>16) sum=(sum&65535)+(sum>>16);
    return ~sum;
}
static uint16_t stall_port;
static void inject(int src,int dst,int flags,uint32_t seq,uint32_t ack,const void *data,int n) {
    uint8_t batch[1505]={4}, *p=batch+5;
    int size=n+(flags?40:28);
    batch[1]=size;batch[2]=size>>8;
    p[0]=0x45; put16(p+2,size); p[8]=64; p[9]=flags?6:17;
    put32(p+12,0x0a490001);put32(p+16,dst==53?0xc6120002:dst==stall_port?0xcb007109:0x7f000001);
    put16(p+10,checksum(p,20,0));
    put16(p+20,src);put16(p+22,dst);
    if(n) memcpy(p+size-n,data,n);
    if(flags) {
        put32(p+24,seq);put32(p+28,ack);
        p[32]=0x50;p[33]=flags;put16(p+34,32768);
        put16(p+36,checksum(p+12,size-12,6+size-20));
    } else put16(p+24,n+8);
#ifdef __APPLE__
    assert(ar_tun_inject(tun,batch,size+5)==1);
#else
    assert(send(pairfd[0],p,size,0)==size);
#endif
}
static void wait_readable(int fd,const char *name,int line) {
    struct pollfd p={.fd=fd,.events=POLLIN};
    int events=poll(&p,1,2000);
    if(events!=1 || !(p.revents&POLLIN)) {
        fprintf(stderr,"poll failed on %s (fd=%d, line=%d, result=%d, revents=%x, tcp=%u, udp=%u)\n",
                name,fd,line,events,p.revents,tcp_port,udp_port);
        abort();
    }
}
#define ready(fd) wait_readable((fd),#fd,__LINE__)
static int receive(int proto,int client) {
#ifdef __APPLE__
    static uint8_t batch[8192];
    static int begin=0,end=0;
    if(begin==end) {
        begin=0;end=ar_tun_read(tun,batch,sizeof(batch),1000);
    }
    if(end-begin<25 || batch[begin]!=4) {
        fprintf(stderr,"TUN read failed: protocol=%d port=%d bytes=%d offset=%d\n",proto,client,end,begin);
        abort();
    }
    int n=batch[begin+1]+256*batch[begin+2];
    assert(!batch[begin+3] && !batch[begin+4] && n<=sizeof(reply) && begin+5+n<=end);
    memcpy(reply,batch+begin+5,n); begin+=5+n;
#else
    ready(pairfd[0]);
    int n=recv(pairfd[0],reply,sizeof(reply),0);
#endif
    if(n<28||get16(reply+2)!=n||reply[9]!=proto||(client && get16(reply+22)!=client)) {
        fprintf(stderr,"unexpected want proto=%d port=%d got size=%d length=%d proto=%d port=%d flags=%x\n",proto,client,n,get16(reply+2),reply[9],get16(reply+22),reply[33]);
        abort();
    }
    return n;
}
static void connect_one(int i) {
    inject(31000+i,tcp_port,2,7,0,NULL,0);
    receive(6,31000+i);
    assert((reply[33]&0x17)==0x12);
    uint32_t seq=((uint32_t)get16(reply+24)<<16)|get16(reply+26);
    next_seq[i]=seq+1;
    inject(31000+i,tcp_port,16,8,next_seq[i],NULL,0);
    ready(listener);
    peers[i]=accept(listener,NULL,NULL);
    assert(peers[i]>=0);
}
static void tcp_round(int i,int round) {
    uint8_t data[PAYLOAD],out[PAYLOAD];
    memset(data,i+round,sizeof(data));
    uint32_t seq=8+round*PAYLOAD;
    inject(31000+i,tcp_port,24,seq,next_seq[i],data,PAYLOAD);
    ready(peers[i]);
    assert(recv(peers[i],out,PAYLOAD,MSG_WAITALL)==PAYLOAD && !memcmp(data,out,PAYLOAD));
    receive(6,31000+i);
    assert((reply[33]&0x17)==0x10);
    assert(write(peers[i],data,PAYLOAD)==PAYLOAD);
    // The synthetic SYN has no MSS option. A 1200-byte write may
    // legitimately arrive in several TCP segments.
    for(int done=0;done<PAYLOAD;) {
        int n=receive(6,31000+i), off=20+4*(reply[32]>>4);
        assert(n>off && n-off<=PAYLOAD-done && !memcmp(reply+off,data+done,n-off));
        uint32_t remote=((uint32_t)get16(reply+24)<<16)|get16(reply+26);
        assert(next_seq[i]==remote);
        next_seq[i]+=n-off;
        done+=n-off;
        inject(31000+i,tcp_port,16,seq+PAYLOAD,next_seq[i],NULL,0);
    }
}
static void udp_round(int i,int round) {
    uint8_t data[PAYLOAD],out[PAYLOAD];
    memset(data,i+round,sizeof(data));
    inject(32000+i,udp_port,0,0,0,data,PAYLOAD);
    ready(udp);
    struct sockaddr_in addr;
    socklen_t size=sizeof(addr);
    assert(recvfrom(udp,out,sizeof(out),0,(void*)&addr,&size)==PAYLOAD && !memcmp(out,data,PAYLOAD));
    assert(sendto(udp,out,PAYLOAD,0,(void*)&addr,size)==PAYLOAD);
    assert(receive(17,32000+i)==28+PAYLOAD && !memcmp(reply+28,data,PAYLOAD));
}
static void dns_round(int i) {
    uint8_t q[]={0,0,1,0,0,1,0,0,0,0,0,0,4,'s','o','a','k',4,'t','e','s','t',0,0,1,0,1};
    put16(q,i+1);
    inject(33000+i,53,0,0,0,q,sizeof(q));
    int n=receive(17,33000+i);
    assert(n>=44 && get16(reply+28)==i+1 && (reply[30]&128) && get16(reply+34)==1);
}
static void wait_for(const char *field,int expected) {
    char key[96],status[8192];
    snprintf(key,sizeof(key),"\"%s\":",field);
    for(int i=0;i<200;i++) {
        assert(ar_core_status(core,status,sizeof(status))<sizeof(status));
        const char *value=strstr(status,key);
        if(value && atoi(value+strlen(key))==expected)return;
        usleep(5000);
    }
    puts(status);
    fprintf(stderr,"Expected %s=%d\n",field,expected);
    abort();
}
