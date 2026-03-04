package main

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	"github.com/aws/aws-sdk-go-v2/service/ec2/types"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/smithy-go"
	"google.golang.org/adk/tool"
)

type s3AuditArgs struct {
	BucketName string `json:"bucket_name" jsonschema:"The name of the S3 bucket to audit."`
}

type s3AuditResult struct {
	Report string `json:"report"`
}

type iamAuditArgs struct {
	Username string `json:"username" jsonschema:"The IAM username to check."`
}

type iamAuditResult struct {
	Status string `json:"status"`
}

type vpcAuditArgs struct {
	VpcID string `json:"vpc_id" jsonschema:"The VPC ID to audit for open ports."`
}

type vpcAuditResult struct {
	Findings string `json:"findings"`
}

func auditS3Bucket(ctx tool.Context, args s3AuditArgs, client *s3.Client) (s3AuditResult, error) {
	_, err := client.HeadBucket(ctx, &s3.HeadBucketInput{
		Bucket: aws.String(args.BucketName),
	})

	if err != nil {
		var oe *smithy.GenericAPIError
		if errors.As(err, &oe) && oe.ErrorCode() == "NotFound" {
			return s3AuditResult{Report: fmt.Sprintf("I checked for the bucket '%s', but it does not appear to exist in this account.", args.BucketName)}, nil
		}
		return s3AuditResult{}, fmt.Errorf("error verifying bucket existence: %v", err)
	}

	input := &s3.GetPublicAccessBlockInput{Bucket: aws.String(args.BucketName)}
	resp, err := client.GetPublicAccessBlock(ctx, input)

	securityStatus := "Public Access Block is NOT configured (this may be a risk)."
	if err == nil && resp.PublicAccessBlockConfiguration != nil {
		conf := resp.PublicAccessBlockConfiguration
		securityStatus = fmt.Sprintf(
			"Public Access Block is active. Settings: BlockPublicAcls=%t, IgnorePublicAcls=%t, BlockPublicPolicy=%t, RestrictPublicBuckets=%t",
			conf.BlockPublicAcls, conf.IgnorePublicAcls, conf.BlockPublicPolicy, conf.RestrictPublicBuckets,
		)
	}

	report := fmt.Sprintf("Bucket '%s' exists and is reachable. %s", args.BucketName, securityStatus)
	return s3AuditResult{Report: report}, nil
}

func getIAMUserStatus(ctx tool.Context, args iamAuditArgs, client *iam.Client) (iamAuditResult, error) {
	input := &iam.GetUserInput{UserName: aws.String(args.Username)}
	resp, err := client.GetUser(ctx, input)
	if err != nil {
		return iamAuditResult{Status: fmt.Sprintf("User %s not found: %v", args.Username, err)}, nil
	}
	status := fmt.Sprintf("User: %s, ID: %s, Created: %s",
		*resp.User.UserName, *resp.User.UserId, resp.User.CreateDate)
	return iamAuditResult{Status: status}, nil
}

func auditSecurityGroups(ctx tool.Context, args vpcAuditArgs, client *ec2.Client) (vpcAuditResult, error) {
	input := &ec2.DescribeSecurityGroupsInput{
		Filters: []types.Filter{{Name: aws.String("vpc-id"), Values: []string{args.VpcID}}},
	}
	resp, err := client.DescribeSecurityGroups(ctx, input)
	if err != nil {
		return vpcAuditResult{}, fmt.Errorf("failed to describe security groups: %w", err)
	}
	var report strings.Builder
	for _, sg := range resp.SecurityGroups {
		report.WriteString(fmt.Sprintf("SG: %s (%s)\n", aws.ToString(sg.GroupId), aws.ToString(sg.GroupName)))
		for _, perm := range sg.IpPermissions {
			port := 0
			if perm.FromPort != nil {
				port = int(*perm.FromPort)
			}
			for _, rangeIp := range perm.IpRanges {
				report.WriteString(fmt.Sprintf(" - Port: %d, CIDR: %s\n", port, aws.ToString(rangeIp.CidrIp)))
			}
		}
	}
	return vpcAuditResult{Findings: report.String()}, nil
}

func CheckS3PublicAccess(
	ctx context.Context,
	client *s3.Client,
	bucketName string,
) (string, error) {
	input := &s3.GetPublicAccessBlockInput{
		Bucket: aws.String(bucketName),
	}

	resp, err := client.GetPublicAccessBlock(ctx, input)
	if err != nil {
		return "", fmt.Errorf("failed to get public access block: %v", err)
	}

	conf := resp.PublicAccessBlockConfiguration
	return fmt.Sprintf(
		"Bucket: %s, BlockPublicAcls: %t, IgnorePublicAcls: %t, BlockPublicPolicy: %t, RestrictPublicBuckets: %t",
		bucketName,
		conf.BlockPublicAcls,
		conf.IgnorePublicAcls,
		conf.BlockPublicPolicy,
		conf.RestrictPublicBuckets,
	), nil
}

func GetIAMUserStatus(
	ctx context.Context,
	client *iam.Client,
	username string,
) (string, error) {
	input := &iam.GetUserInput{
		UserName: aws.String(username),
	}

	resp, err := client.GetUser(ctx, input)
	if err != nil {
		return fmt.Sprintf("User %s not found or error occurred: %v", username, err), nil
	}

	return fmt.Sprintf("User: %s, ID: %s, Created: %s",
		*resp.User.UserName, *resp.User.UserId, resp.User.CreateDate), nil
}

func AuditSecurityGroups(
	ctx context.Context,
	client *ec2.Client,
	vpcID string,
) (string, error) {
	input := &ec2.DescribeSecurityGroupsInput{
		Filters: []types.Filter{
			{
				Name:   aws.String("vpc-id"),
				Values: []string{vpcID},
			},
		},
	}

	resp, err := client.DescribeSecurityGroups(ctx, input)
	if err != nil {
		return "", fmt.Errorf("failed to describe security groups: %w", err)
	}

	var report string
	for _, sg := range resp.SecurityGroups {
		groupId := aws.ToString(sg.GroupId)
		groupName := aws.ToString(sg.GroupName)

		report += fmt.Sprintf("SG: %s (%s)\n", groupId, groupName)

		for _, perm := range sg.IpPermissions {
			fromPort := 0
			if perm.FromPort != nil {
				fromPort = int(*perm.FromPort)
			}

			for _, rangeIp := range perm.IpRanges {
				report += fmt.Sprintf(
					" - Port: %d, CIDR: %s\n",
					fromPort,
					aws.ToString(rangeIp.CidrIp),
				)
			}
		}
	}
	return report, nil
}
