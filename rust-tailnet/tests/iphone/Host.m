// Standalone iPhone harness. Never requests Network Extension privileges.
#import <UIKit/UIKit.h>
#include <stdlib.h>

extern char *PhoneFixture(char *root);
extern int GuestRust(int, char **);

@interface GuestScene : UIResponder <UIWindowSceneDelegate>
@property(nonatomic, strong) UIWindow *window;
@end
@interface GuestHost : UIResponder <UIApplicationDelegate>
@end
@implementation GuestHost
- (UISceneConfiguration *)application:(UIApplication *)application configurationForConnectingSceneSession:(UISceneSession *)session options:(UISceneConnectionOptions *)options {
    UISceneConfiguration *config=[[UISceneConfiguration alloc] initWithName:@"Lab" sessionRole:session.role];
    config.delegateClass=GuestScene.class;
    return config;
}
@end
@implementation GuestScene
- (void)scene:(UIScene *)scene willConnectToSession:(UISceneSession *)session options:(UISceneConnectionOptions *)options {
    self.window = [[UIWindow alloc] initWithWindowScene:(UIWindowScene *)scene];
    UIViewController *vc = [UIViewController new];
    self.window.rootViewController = vc;
    UILabel *message = [[UILabel alloc] initWithFrame:vc.view.bounds];
    message.textAlignment = NSTextAlignmentCenter;
    message.numberOfLines = 0;
    message.backgroundColor = UIColor.systemBackgroundColor;
    message.text = @"AppRoute · 本机连接测试\n未启用系统 VPN";
    [vc.view addSubview:message];
    [self.window makeKeyAndVisible];
}
@end
int main(int argc,char **argv) {
    @autoreleasepool {
    fprintf(stderr,"TailnetLab v4, backend rust\n");
    NSString *path = [NSHomeDirectory() stringByAppendingPathComponent:@"Documents/guest.log"];
    [@"starting" writeToFile:path atomically:YES encoding:NSUTF8StringEncoding error:nil];
    if (!freopen(path.fileSystemRepresentation,"w",stdout)) exit(4);
    if (dup2(fileno(stdout),STDERR_FILENO)<0) exit(5);
    setbuf(stdout,NULL);
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED,0), ^{
        @autoreleasepool {
            NSString *root=[NSTemporaryDirectory() stringByAppendingPathComponent:NSUUID.UUID.UUIDString];
            if (![NSFileManager.defaultManager createDirectoryAtPath:root withIntermediateDirectories:YES attributes:nil error:nil]) exit(2);
            char *home=strdup(root.fileSystemRepresentation);
            fprintf(stderr, "LOCAL BEGIN rust\n");
            char *control=PhoneFixture(home);
            if (!control || !strchr(control,' ')) { fprintf(stderr,"LOCAL FIXTURE FAILED\n"); exit(3); }
            char *peer=strchr(control,' ');
            *peer++=0;
            char *av[]={"guest",control,peer,home,NULL};
            int rc=GuestRust(4,av);
            fprintf(stderr,"LOCAL END %d\n",rc);
            fflush(NULL);
            exit(rc);
        }
    });
        return UIApplicationMain(argc,argv,nil,NSStringFromClass(GuestHost.class));
    }
}
