#include <stdio.h>

long long factorial(int number){
  long long result = 1;
  for (int i = 1; i <= number; i++){
    result *= i;
  }
  return result;
}

int main(){
  int number;
  printf("\n\n\nWich number you want to use factorial to?: \n");
  if (scanf("%d", &number) != 1) {
    printf("Invalid input\n");
    return 1;
  }
  if (number < 0) {
    printf("Factorial is not defined for negative numbers\n");
    return 1;
  }
  if (number > 20) {
    printf("Too large number\n");
    return 1;
  }
  long long x = factorial(number);
  printf("\nFactorial of %d is %lld.\n", number, x);
  return 0;
}
