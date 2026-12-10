#include <errno.h>
#include <ctype.h>
#include <dirent.h>
#include <fcntl.h>
#include <libproc.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/proc_info.h>
#include <sys/wait.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <time.h>
#include <termios.h>
#include <unistd.h>
struct unique_info{unsigned char uuid[16];uint64_t id,parent;int version,parent_version;uint64_t reserved[2];};
struct identity{struct proc_bsdinfo bsd;struct unique_info unique;};
static void report(const char *root,const char *role){
 char path[2048],pending[2048];snprintf(path,sizeof(path),"%s/%s.json",root,role);snprintf(pending,sizeof(pending),"%s.next",path);FILE *out=fopen(pending,"w");if(!out)_exit(21);
 struct identity info={0};int count=proc_pidinfo(getpid(),18,0,&info,sizeof(info));
 fprintf(out,"{\"pid\":%d,\"parent\":%d,\"sid\":%d,\"group\":%d,\"uid\":%d,\"unique_id\":%llu,\"idversion\":%d,\"identity_bytes\":%d,\"stdio\":[%s,%s,%s]}\n",getpid(),getppid(),getsid(0),getpgrp(),getuid(),(unsigned long long)info.unique.id,info.unique.version,count,isatty(0)?"true":"false",isatty(1)?"true":"false",isatty(2)?"true":"false");if(fclose(out)||rename(pending,path))_exit(22);
}
static void step(const char *root,const char *text){
 char path[2048],line[256];snprintf(path,sizeof(path),"%s/payload-steps",root);int length=snprintf(line,sizeof(line),"%d %s\n",getpid(),text);
 int fd=open(path,O_WRONLY|O_APPEND|O_CREAT,0600);if(fd<0)_exit(23);if(write(fd,line,length)!=length)_exit(24);close(fd);
}
static void leaf_live(const char *root,const char *program,time_t until,unsigned counter){
 char finish[2048],beat[2048],pending[2048],repeat[2048];
 snprintf(finish,sizeof(finish),"%s/finish-leaf",root);snprintf(beat,sizeof(beat),"%s/leaf-heartbeat",root);
 snprintf(pending,sizeof(pending),"%s/leaf-heartbeat.next",root);snprintf(repeat,sizeof(repeat),"%s/repeat-exec",root);
 while(access(finish,F_OK)&&time(NULL)<until){
  FILE *out=fopen(pending,"w");if(out){fprintf(out,"%u",counter++);fclose(out);if(rename(pending,beat))_exit(50);}
  if(!access(repeat,F_OK)){char end[32],cycle[32];snprintf(end,sizeof(end),"%lld",(long long)until);snprintf(cycle,sizeof(cycle),"%u",counter);
   usleep(500);execl(program,program,"exec-leaf",root,end,cycle,(char *)NULL);_exit(51);}
  usleep(10000);
 }
 _exit(0);
}
int main(int argc,char **argv){
 if(argc==5&&!strcmp(argv[1],"exec-leaf")){leaf_live(argv[2],argv[0],(time_t)strtoll(argv[3],NULL,10),(unsigned)strtoul(argv[4],NULL,10));}

 if(argc==2&&!strcmp(argv[1],"hold")){printf("READY %d\n",getpid());fflush(stdout);char data[1];while(read(0,data,1)>0){}return 0;}
 if(argc!=3||strcmp(argv[1],"root"))return 2;
 const char *root=argv[2];
 const char *directory=getenv("WARDEN_SOCKET_DIR");if(!directory)return 45;
 char session_path[2048];snprintf(session_path,sizeof(session_path),"%s/session-directory",root);
 FILE *session_out=fopen(session_path,"w");if(!session_out)return 48;fprintf(session_out,"%s",directory);fclose(session_out);DIR *entries=opendir(directory);if(!entries)return 46;int markers=0,denied=0;struct dirent *entry;
 while((entry=readdir(entries))){if(strlen(entry->d_name)!=34||strncmp(entry->d_name,"m-",2)||!isxdigit((unsigned char)entry->d_name[2]))continue;char file[2048];snprintf(file,sizeof(file),"%s/%s",directory,entry->d_name);markers++;errno=0;int fd=open(file,O_WRONLY|O_APPEND);if(fd<0&&errno==EPERM)denied++;if(fd>=0)close(fd);}
 closedir(entries);char protection[2048];snprintf(protection,sizeof(protection),"%s/marker-write.json",root);FILE *protection_out=fopen(protection,"w");if(!protection_out)return 47;fprintf(protection_out,"{\"count\":%d,\"denied\":%d}\n",markers,denied);fclose(protection_out);
 int protected_count=0;
 const char *protected_names[]={"m-owner-v1","m-owner-v1","m-control/payload"};
 int protected_flags[]={O_RDONLY,O_WRONLY,O_WRONLY|O_CREAT};
 for(int i=0;i<3;i++){char path[2048];snprintf(path,sizeof(path),"%s/%s",directory,protected_names[i]);errno=0;
  int fd=open(path,protected_flags[i],0600);if(fd<0&&errno==EPERM)protected_count++;if(fd>=0)close(fd);}
 char control[2048];snprintf(control,sizeof(control),"%s/m-control",directory);DIR *private_entries=opendir(control);
 int listed=private_entries!=NULL;if(private_entries)closedir(private_entries);
 char channel[2048];snprintf(channel,sizeof(channel),"%s/m-control/payload-fifo",directory);errno=0;
 if(mkfifo(channel,0600)<0&&errno==EPERM)protected_count++;else unlink(channel);
 char control_result[2048];snprintf(control_result,sizeof(control_result),"%s/control-protection.json",root);
 FILE *control_out=fopen(control_result,"w");if(!control_out)return 49;fprintf(control_out,"{\"count\":4,\"denied\":%d,\"listed\":%d}\n",protected_count,listed);fclose(control_out);
 char gate[2048];snprintf(gate,sizeof(gate),"%s/start-fork",root);report(root,"root");step(root,"root reported");
 if(isatty(0)){struct termios modes;if(tcgetattr(0,&modes))return 41;modes.c_lflag&=~ECHO;if(tcsetattr(0,TCSANOW,&modes))return 42;}
 time_t until=time(NULL)+25;while(access(gate,F_OK)&&time(NULL)<until)usleep(5000);if(access(gate,F_OK)){step(root,"root found no start-fork");return 3;}
 step(root,"root saw start-fork");
 int released[2],detached[2];if(pipe(released)||pipe(detached))return 4;pid_t middle=fork();if(middle<0)return 5;
 if(!middle){close(released[1]);close(detached[0]);report(root,"middle");pid_t leaf=fork();if(leaf<0)_exit(6);if(leaf){step(root,"middle forked the leaf");_exit(0);}
  if(setsid()<0)_exit(7);step(root,"leaf detached");if(write(detached[1],"D",1)!=1)_exit(12);close(detached[1]);
  char value;if(read(released[0],&value,1)!=1||value!='G')_exit(8);close(released[0]);report(root,"leaf");step(root,"leaf reported");
  leaf_live(root,argv[0],time(NULL)+30,0);

 }
 close(released[0]);close(detached[1]);int status=0;if(waitpid(middle,&status,0)!=middle||status!=0)return 9;
 char ended[2048];snprintf(ended,sizeof(ended),"%s/middle-reaped",root);FILE *out=fopen(ended,"w");if(!out)return 10;fprintf(out,"%d",middle);fclose(out);
 step(root,"root reaped the middle");
 char value;if(read(detached[0],&value,1)!=1||value!='D'){step(root,"root saw the leaf end before it detached");return 13;}close(detached[0]);
 if(write(released[1],"G",1)!=1)return 11;close(released[1]);step(root,"root released the leaf");return 0;
}
