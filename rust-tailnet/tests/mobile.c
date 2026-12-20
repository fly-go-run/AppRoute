// Guest-process integration test. No VPN entitlement or OS tunnel is needed.
#include "approute_rust.h"
#include <arpa/inet.h>
#include <assert.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <unistd.h>
#ifdef PHONE_FIXTURE
#include <time.h>
static void measure_echo(int fd) {
    unsigned char payload[16384], reply[16384];
    for(size_t i=0;i<sizeof payload;i++) payload[i]=(unsigned char)i;
    uint64_t start=clock_gettime_nsec_np(CLOCK_MONOTONIC_RAW);
    for(int i=0;i<256;i++){
        payload[0]=(unsigned char)i;
        for(size_t done=0;done<sizeof payload;){
            ssize_t n=write(fd,payload+done,sizeof payload-done);
            assert(n>0); done+=(size_t)n;
        }
        for(size_t done=0;done<sizeof reply;){
            ssize_t n=read(fd,reply+done,sizeof reply-done);
            assert(n>0); done+=(size_t)n;
        }
        assert(!memcmp(payload,reply,sizeof payload));
    }
    printf("LOCAL TCP MiBs=%.3f\n",4e9/(clock_gettime_nsec_np(CLOCK_MONOTONIC_RAW)-start));
}
#endif
#ifdef __ANDROID__
#include <ifaddrs.h>
extern void ArTsAndroidLink(const char *);
// Emulate the host's LinkProperties callback with this emulator's own
// physical interface; the backend uses these addresses as its local endpoints.
static void update_link(void) {
    struct ifaddrs *head=NULL;
    assert(getifaddrs(&head)==0);
    int found=0;
    for(struct ifaddrs *i=head;i;i=i->ifa_next){
        if(!i->ifa_addr || i->ifa_addr->sa_family!=AF_INET || !i->ifa_netmask) continue;
        if(strncmp(i->ifa_name,"wlan",4) && strncmp(i->ifa_name,"eth",3)) continue;
        char addr[INET_ADDRSTRLEN], json[256];
        const struct sockaddr_in *v4=(const struct sockaddr_in*)i->ifa_addr;
        const struct sockaddr_in *mask=(const struct sockaddr_in*)i->ifa_netmask;
        assert(inet_ntop(AF_INET,&v4->sin_addr,addr,sizeof(addr)));
        int bits=__builtin_popcount(mask->sin_addr.s_addr);
        snprintf(json,sizeof(json),"{\"name\":\"%s\",\"mtu\":1500,\"addresses\":[\"%s/%d\"]}",i->ifa_name,addr,bits);
        ArTsAndroidLink(json);
        found=1;
        break;
    }
    freeifaddrs(head);
    assert(found);
}
#endif

static int exchange(ArTun *tun, const char *ip, unsigned port, const void *payload, size_t n, unsigned char *out) {
    unsigned char frame[512] = {4};
    unsigned char *b = frame+5;
    assert(n<450);
    unsigned total=28+n;
    frame[1]=total; frame[2]=total>>8;
    b[0]=0x45; b[2]=total>>8; b[3]=total; b[8]=64; b[9]=17;
    assert(inet_pton(AF_INET,"10.73.0.1",b+12)==1);
    assert(inet_pton(AF_INET,ip,b+16)==1);
    unsigned sum=0;
    for(int i=0;i<20;i+=2) sum+=b[i]*256+b[i+1];
    while(sum>65535) sum=(sum>>16)+(sum&65535);
    b[10]=(~sum)>>8; b[11]=~sum;
    b[20]=122; b[21]=183; b[22]=port>>8; b[23]=port;
    b[24]=(n+8)>>8; b[25]=n+8;
    memcpy(b+28,payload,n);
    assert(ar_tun_inject(tun,frame,total+5)==1);
    for(int i=0;i<8;i++){
        int count=ar_tun_read(tun,out,4096,1000);
        if(count>=33 && !memcmp(out+17,b+16,4) && out[27]==122 && out[28]==183){
            memmove(out,out+33,count-33);
            return count-33;
        }
    }
    return -1;
}
static void echo(int fd){
    char c=0;
    assert(write(fd,"A",1)==1);
    assert(read(fd,&c,1)==1 && c=='A');
}
int main(int argc,char **argv){
    assert(argc==4);
    alarm(65);
    signal(SIGPIPE,SIG_IGN);
    setbuf(stdout,NULL);
    assert(!strncmp(argv[1],"http://127.0.0.1:",17));
    setenv("APPROUTE_LAB_CONTROL",argv[1],1);
    setenv("APPROUTE_LAB_KEY","tskey-auth-kTESTSECRET1234567890-abcdefghijklmnopqrstuvwxyz0123",1);
    const char *peer=argv[2], *home=argv[3];
    unsigned char address[4];
    assert(inet_pton(AF_INET,peer,address)==1);
    assert(address[0]==100 && address[1]>=64 && address[1]<=127);
#ifdef __ANDROID__
    update_link();
#endif
    assert(ArTsConfigure(1,home,"{\"hostname\":\"ar-guest\"}")==1);
    int ready=0;
    for(int i=0;i<160 && !ready;i++){
        char *s=ArTsStatus(1,1);
        ready=s && strstr(s,"\"running\"") && strstr(s,peer);
        if(i==159 && s){
            if(strstr(s,"\"stopped\"")) puts("guest stopped");
            if(strstr(s,"\"needs-login\"")) puts("guest needs-login");
            if(strstr(s,"\"starting\"")) puts("guest starting");
        }
        if(s)ArTsFree(s);
        if(!ready)usleep(100000);
    }
    assert(ready);
    puts("guest ready");
    const char *config="{\"version\":1,\"rules\":\"MATCH,REJECT\",\"dns\":{\"tunServers\":[\"10.73.0.2\"],\"fakeIpRange\":\"198.18.0.1/16\",\"filterAAAA\":true}}";
    ArCoreOptions options={.struct_size=sizeof options,.tailnet=1,.tailnet_dial=ArTsDial,.tailnet_dns=ArTsDNS};
    ArCore *core=ar_core_start(config,&options);
    assert(core);
    ArTun *tun=ar_tun_start(core,1500,"guest","","",false);
    assert(tun);
    unsigned char out[4096]={0};
    const unsigned char query[]="\0\1\1\0\0\1\0\0\0\0\0\0\4peer\13lab-tailnet\2ts\3net\0\0\1\0\1";
    int n=exchange(tun,"10.73.0.2",53,query,sizeof(query)-1,out);
    assert(n>12 && !memcmp(out+n-4,address,4));
    puts("guest TUN DNS passed");
    ArFlowOptions flow={.struct_size=sizeof flow,.mode=AR_FLOW_STRICT,.process="",.path="",.user=""};
    int fd=ar_core_open_tcp(core,peer,7001,&flow);
    assert(fd>=0);
    echo(fd);
    assert(exchange(tun,peer,7002,"one",3,out)==3 && !memcmp(out,"one",3));
    puts("guest TCP and TUN UDP passed");
#ifdef PHONE_FIXTURE
    measure_echo(fd);
#endif
    assert(ar_core_apply(core,config,&options)==0);
#ifdef __ANDROID__
    ArTsAndroidLink(NULL);
    ArTsRebind(1);
    update_link();
#endif
    ArTsRebind(1);
    usleep(3500000);
    char *s=ArTsStatus(1,0);
    assert(s && strstr(s,"\"rebinds\":") && !strstr(s,"\"rebinds\":0"));
    ArTsFree(s);
    echo(fd);
    close(fd);
    assert(exchange(tun,peer,7002,"two",3,out)==3 && !memcmp(out,"two",3));
    ArTsStop(1);
    assert(ArTsDial(1,peer,7001,0)<0);
    n=exchange(tun,"10.73.0.2",53,query,sizeof(query)-1,out);
    assert(n>=12 && (out[3]&15)==2);
    ar_tun_cancel(tun); ar_tun_stop(tun); ar_core_stop(core);
    struct rusage u;
    assert(getrusage(RUSAGE_SELF,&u)==0);
    printf("MOBILE PASS maxrss_raw=%ld\n",(long)u.ru_maxrss);
    return 0;
}
