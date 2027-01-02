#include "mobile_packets.h"

static void report(const char *phase) {
    struct rusage u;
    assert(!getrusage(RUSAGE_SELF,&u));
#ifdef __APPLE__
    task_vm_info_data_t info={0};
    mach_msg_type_number_t count=TASK_VM_INFO_COUNT;
    assert(task_info(mach_task_self(),TASK_VM_INFO,(task_info_t)&info,&count)==KERN_SUCCESS);
    printf("%s footprintKiB=%llu peakFootprintKiB=%llu peakRssKiB=%ld\n",phase,
       (unsigned long long)info.phys_footprint/1024,
       (unsigned long long)info.ledger_phys_footprint_peak/1024,u.ru_maxrss/1024);
#else
    printf("%s peakRssKiB=%ld\n",phase,u.ru_maxrss);
#endif
}
static void recovery(void) {
    // Pressure must protect active streams. The new UDP flow is intentionally denied.
    ar_core_tun_pressure(core,2);
    wait_for("tunPressure",2);
    inject(44000,udp_port,0,0,0,"x",1);
    wait_for("tunPressureDrops",1);
    wait_for("tunUdpCurrent",WIDTH);
    tcp_round(0,4);
    udp_round(0,5);
    dns_round(1024);
    ar_core_tun_pressure(core,0);
    wait_for("tunPressure",0);
    ar_core_clear_cache(core,true);
    // Keep the first bidirectional flow. The rest get no response.
    udp_round(0,6);
    for(int i=1;i<WIDTH;i++) {
        inject(32000+i,udp_port,0,0,0,"x",1);
        ready(udp);
        uint8_t byte;
        assert(recv(udp,&byte,1,0)==1 && byte=='x');
    }
    wait_for("tunUdpCurrent",WIDTH);
    for(int i=0;i<11;i++) {
        sleep(1);
        udp_round(0,7+i);
        tcp_round(0,5+i);
    }
    // 10s eviction threshold passed, 15s idle timeout not reached.
    udp_round(WIDTH,18);
    wait_for("tunUdpEvicted",1);
    wait_for("tunUdpCurrent",WIDTH);
    udp_round(0,19);
    wait_for("tunUdpEvicted",1);
    wait_for("tunUdpRouteFull",0);
    wait_for("tunTcpCurrent",WIDTH);
    puts("PASS pressure admission + recovery, oldest unanswered UDP evicted, active TCP/UDP intact");
}
int main(void) {
    setbuf(stdout,NULL);
    alarm(35);
    struct rlimit limit;
    assert(!getrlimit(RLIMIT_NOFILE,&limit));
    if(limit.rlim_cur<1024){limit.rlim_cur=1024;assert(!setrlimit(RLIMIT_NOFILE,&limit));}
    listener=server(SOCK_STREAM,&tcp_port);assert(!listen(listener,8));
    udp=server(SOCK_DGRAM,&udp_port);
    core=ar_core_start("{\"version\":1,\"rules\":\"MATCH,DIRECT\",\"dns\":{\"tunServers\":[\"198.18.0.2\"],\"fakeIpRange\":\"198.18.0.1/16\"}}",NULL);
    assert(core);
#ifdef __APPLE__
    tun=ar_tun_start(core,4064,"","","",false);
#else
    assert(!socketpair(AF_UNIX,SOCK_DGRAM,0,pairfd));
    assert(!fcntl(pairfd[1],F_SETFL,O_NONBLOCK));
    tun=ar_tun_attach_fd(core,pairfd[1],1500,"Android","",false);
#endif
    assert(tun);
    report("start");
    for(int i=0;i<WIDTH;i++){connect_one(i);udp_round(i,0);}
    report("full");
    for(int r=0;r<4;r++) {
        for(int i=0;i<WIDTH;i++){tcp_round(i,r);udp_round(i,r+1);dns_round(r*WIDTH+i);}
    }
    report("active");
    char status[8192];
    assert(ar_core_status(core,status,sizeof(status))<sizeof(status));
    puts(status);
    assert(strstr(status,"\"tunTcpCurrent\":256") && strstr(status,"\"tunUdpCurrent\":256"));
    assert(strstr(status,"\"tunTcpFull\":0") && strstr(status,"\"tunUdpFull\":0") && strstr(status,"\"tunDnsBusy\":0"));
    recovery();
#ifdef __APPLE__
    ar_tun_cancel(tun);ar_tun_stop(tun);
#else
    assert(ar_tun_active(tun));ar_tun_detach(tun);close(pairfd[0]);close(pairfd[1]);
#endif
    ar_core_stop(core);
    for(int i=0;i<WIDTH;i++)close(peers[i]);
    close(listener);close(udp);
    report("end");
    puts("PASS TCP=256 UDP=256 TCP_echo=1024 UDP_echo=1280 DNS=1024");
}
