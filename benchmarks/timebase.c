#include <mach/mach_time.h>
#include <stdio.h>
int main(void){mach_timebase_info_data_t info;mach_timebase_info(&info);printf("%u/%u\n",info.numer,info.denom);}
