// No VPN, root, or remote service. Use the same binary contract on both
// mobile targets. Exercise many short-lived flows without retaining history.
#include "approute_rust.h"
#include <arpa/inet.h>
#include <assert.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

static atomic_uint ends;
static void event(uint64_t generation, const char *json) {
    assert(generation==7 && strstr(json,"\"port\":53921") && strstr(json,"\"token\":"));
    if (strstr(json,"\"closed\":true")) atomic_fetch_add(&ends,1);
}
static double seconds(struct timeval t) { return t.tv_sec + t.tv_usec/1000000.; }
static int server(int type, struct sockaddr_in *a){
    socklen_t n=sizeof(*a);
    int fd=socket(AF_INET,type,0);
    assert(fd>=0 && bind(fd,(void *)a,n)==0);
    assert(getsockname(fd,(void *)a,&n)==0);
    return fd;
}
static void echo_tcp(ArCore *core, int listener, uint16_t port, uint64_t token){
    ArFlowOptions o={.struct_size=sizeof o,.process="mobile",.path="",.user="fixture",.token=token,.source_port=53921};
    int fd=ar_core_open_tcp(core,"127.0.0.1",port,&o);
    assert(fd>=0);
    int peer=accept(listener,NULL,NULL);
    assert(peer>=0);
    uint8_t data[512],out[512];
    memset(data,(uint8_t)token,sizeof(data));
    assert(write(fd,data,sizeof(data))==sizeof(data));
    assert(recv(peer,out,sizeof(out),MSG_WAITALL)==sizeof(out) && !memcmp(out,data,sizeof(out)));
    assert(write(peer,out,sizeof(out))==sizeof(out));
    assert(recv(fd,out,sizeof(out),MSG_WAITALL)==sizeof(out) && !memcmp(out,data,sizeof(out)));
    close(peer);close(fd);
}
int main(int argc,char **argv){
    alarm(150);
    const int rounds=argc>1?atoi(argv[1]):10;
    assert(rounds>=1 && rounds<=100);
    struct sockaddr_in tcp={.sin_family=AF_INET,.sin_addr.s_addr=htonl(INADDR_LOOPBACK)},udp=tcp;
    int listener=server(SOCK_STREAM,&tcp),sock=server(SOCK_DGRAM,&udp);
    assert(listen(listener,4)==0);
    const char *config="{\"version\":1,\"rules\":\"MATCH,DIRECT\"}";
    uint8_t request[1207]={1,127,0,0,1},in[1300];
    memcpy(request+5,&udp.sin_port,2);
    for(int i=0;i<rounds;i++){
        ArCore *core=ar_core_start(config,NULL);
        assert(core);
        ar_core_events(core,7,event);
        ArFlowOptions o={.struct_size=sizeof o,.process="mobile",.path="",.user="fixture",.token=100000+i,.source_port=53921};
        int fd=ar_core_open_udp(core,&o);
        assert(fd>=0);
        for(int n=0;n<1000;n++){
            if(n%100==0) assert(ar_core_apply(core,config,NULL)==0);
            if(n%10==0) echo_tcp(core,listener,ntohs(tcp.sin_port),1+i*100+n/10);
            memcpy(request+7,&n,sizeof(n));
            assert(write(fd,request,sizeof(request))==sizeof(request));
            struct sockaddr_in src;
            socklen_t size=sizeof(src);
            ssize_t nr=recvfrom(sock,in,sizeof(in),0,(void *)&src,&size);
            assert(nr==1200 && memcmp(in,request+7,1200)==0);
            assert(sendto(sock,in,nr,0,(void *)&src,size)==nr);
            assert(read(fd,in,sizeof(in))==sizeof(request) && memcmp(in,request,sizeof(request))==0);
        }
        assert(write(fd,"",1)==1);close(fd);
        char *stats=ar_core_control(core,"{\"op\":\"status\"}");
        assert(stats && strstr(stats,"\"udpUploadBytes\":1200000") && strstr(stats,"\"tcpUploadBytes\":51200"));
        ar_string_free(stats);
        ar_core_stop(core);
        assert(atomic_load(&ends)==(i+1)*101);
    }
    close(listener);close(sock);
    struct rusage u;
    assert(getrusage(RUSAGE_SELF,&u)==0);
    long rss=u.ru_maxrss;
#ifdef __APPLE__
    rss/=1024;
#endif
    printf("cycles=%d reloads=%d tcp=%d udp=%d final_events=%u cpu_s=%.3f peak_KiB=%ld\n",rounds,rounds*10,rounds*100,rounds*1000,atomic_load(&ends),seconds(u.ru_utime)+seconds(u.ru_stime),rss);
    return 0;
}
