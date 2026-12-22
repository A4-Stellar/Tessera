import * as pulumi from "@pulumi/pulumi";
import * as aws from "@pulumi/aws";
import {
    AppOutputs,
    AppOptions,
    DataOptions,
    DataOutputs,
    NetworkOptions,
    NetworkOutputs,
    ObservabilityOptions,
    ObservabilityOutputs,
} from "../providers/types";

export function createNetwork(options: NetworkOptions): NetworkOutputs {
    const config = new pulumi.Config("aws");
    const region = config.get("region") ?? "us-east-1";
    const vpc = new aws.ec2.Vpc(`${options.name}-vpc`, {
        cidrBlock: "10.20.0.0/16",
        enableDnsHostnames: true,
        enableDnsSupport: true,
        tags: {
            Environment: options.environment,
            Project: "tessera",
            DataClassification: "regulated",
            ManagedBy: "pulumi",
        },
    }, { parent: options.parent });
    const publicSubnet = new aws.ec2.Subnet(`${options.name}-public-a`, {
        vpcId: vpc.id,
        cidrBlock: "10.20.1.0/24",
        availabilityZone: `${region}a`,
        mapPublicIpOnLaunch: true,
    }, { parent: options.parent });
    const privateSubnetA = new aws.ec2.Subnet(`${options.name}-private-a`, {
        vpcId: vpc.id,
        cidrBlock: "10.20.10.0/24",
        availabilityZone: `${region}a`,
    }, { parent: options.parent });
    const privateSubnetB = new aws.ec2.Subnet(`${options.name}-private-b`, {
        vpcId: vpc.id,
        cidrBlock: "10.20.11.0/24",
        availabilityZone: `${region}b`,
    }, { parent: options.parent });
    const appSecurityGroup = new aws.ec2.SecurityGroup(`${options.name}-app-sg`, {
        vpcId: vpc.id,
        description: "Tessera application tasks; internal VPC ingress only",
        ingress: [{ fromPort: 8080, toPort: 8080, protocol: "tcp", cidrBlocks: ["10.20.0.0/16"] }],
        egress: [{ fromPort: 0, toPort: 0, protocol: "-1", cidrBlocks: ["0.0.0.0/0"] }],
    }, { parent: options.parent });
    const databaseSecurityGroup = new aws.ec2.SecurityGroup(`${options.name}-database-sg`, {
        vpcId: vpc.id,
        description: "Aurora accepts PostgreSQL only from application tasks",
        ingress: [{ fromPort: 5432, toPort: 5432, protocol: "tcp", securityGroups: [appSecurityGroup.id] }],
        egress: [{ fromPort: 0, toPort: 0, protocol: "-1", cidrBlocks: ["0.0.0.0/0"] }],
    }, { parent: options.parent });
    const cacheSecurityGroup = new aws.ec2.SecurityGroup(`${options.name}-cache-sg`, {
        vpcId: vpc.id,
        description: "Redis accepts traffic only from application tasks",
        ingress: [{ fromPort: 6379, toPort: 6379, protocol: "tcp", securityGroups: [appSecurityGroup.id] }],
        egress: [{ fromPort: 0, toPort: 0, protocol: "-1", cidrBlocks: ["0.0.0.0/0"] }],
    }, { parent: options.parent });
    return {
        networkId: vpc.id,
        subnetIds: pulumi.all([publicSubnet.id, privateSubnetA.id, privateSubnetB.id]),
        appSecurityGroupId: appSecurityGroup.id,
        databaseSecurityGroupId: databaseSecurityGroup.id,
        cacheSecurityGroupId: cacheSecurityGroup.id,
    };
}

export function createData(options: DataOptions): DataOutputs {
    const config = new pulumi.Config();
    const privateSubnets = options.network.subnetIds.apply(ids => ids.slice(1));
    const databaseSubnets = new aws.rds.SubnetGroup(`${options.name}-database-subnets`, {
        subnetIds: privateSubnets,
    }, { parent: options.parent });
    const cacheSubnets = new aws.elasticache.SubnetGroup(`${options.name}-cache-subnets`, {
        subnetIds: privateSubnets,
    }, { parent: options.parent });
    const cluster = new aws.rds.Cluster(`${options.name}-aurora`, {
        engine: aws.rds.EngineType.AuroraPostgresql,
        engineMode: "provisioned",
        engineVersion: "15.4",
        databaseName: "tessera",
        masterUsername: "tessera_admin",
        masterPassword: config.requireSecret("dbPassword"),
        dbSubnetGroupName: databaseSubnets.name,
        vpcSecurityGroupIds: options.network.databaseSecurityGroupId!.apply(id => [id]),
        storageEncrypted: true,
        tags: {
            Environment: options.environment,
            Project: "tessera",
            DataClassification: "regulated",
            ManagedBy: "pulumi",
        },
        serverlessv2ScalingConfiguration: { minCapacity: 0.5, maxCapacity: 8 },
        skipFinalSnapshot: options.environment !== "prod",
        deletionProtection: options.environment === "prod",
    }, { parent: options.parent });
    new aws.rds.ClusterInstance(`${options.name}-aurora-instance`, {
        clusterIdentifier: cluster.id,
        instanceClass: "db.serverless",
        engine: aws.rds.EngineType.AuroraPostgresql,
        engineVersion: cluster.engineVersion,
        dbSubnetGroupName: databaseSubnets.name,
    }, { parent: options.parent });
    const cache = new aws.elasticache.ServerlessCache(`${options.name}-redis`, {
        name: `tessera-${options.environment}-redis`,
        engine: "redis",
        subnetIds: cacheSubnets.subnetIds,
        securityGroupIds: options.network.cacheSecurityGroupId!.apply(id => [id]),
        description: "Tessera application cache",
    }, { parent: options.parent });
    return {
        databaseEndpoint: cluster.endpoint,
        cacheEndpoint: cache.endpoints.apply(endpoints => endpoints?.[0]?.address ?? ""),
    };
}

export function createApp(options: AppOptions): AppOutputs {
    const config = new pulumi.Config("aws");
    const region = config.get("region") ?? "us-east-1";
    const cluster = new aws.ecs.Cluster(`${options.name}-ecs`, {}, { parent: options.parent });
    const executionRole = new aws.iam.Role(`${options.name}-task-execution-role`, {
        assumeRolePolicy: aws.iam.assumeRolePolicyForPrincipal({ Service: "ecs-tasks.amazonaws.com" }),
    }, { parent: options.parent });
    new aws.iam.RolePolicyAttachment(`${options.name}-task-execution-policy`, {
        role: executionRole.name,
        policyArn: aws.iam.ManagedPolicy.AmazonECSTaskExecutionRolePolicy,
    }, { parent: options.parent });
    const logGroup = new aws.cloudwatch.LogGroup(`${options.name}-app-logs`, {
        retentionInDays: options.environment === "prod" ? 90 : 14,
    }, { parent: options.parent });
    const task = new aws.ecs.TaskDefinition(`${options.name}-task`, {
        family: `tessera-${options.environment}`,
        cpu: "256",
        memory: "512",
        networkMode: "awsvpc",
        requiresCompatibilities: ["FARGATE"],
        executionRoleArn: executionRole.arn,
        containerDefinitions: logGroup.name.apply(group => JSON.stringify([{
            name: "api",
            image: config.get("image") ?? "public.ecr.aws/docker/library/nginx:stable",
            essential: true,
            portMappings: [{ containerPort: 8080, protocol: "tcp" }],
            environment: [
                { name: "DATABASE_HOST", value: options.data.databaseEndpoint },
                { name: "CACHE_HOST", value: options.data.cacheEndpoint },
            ],
            logConfiguration: { logDriver: "awslogs", options: { "awslogs-group": group, "awslogs-region": region, "awslogs-stream-prefix": "api" } },
        }])),
    }, { parent: options.parent });
    const service = new aws.ecs.Service(`${options.name}-service`, {
        cluster: cluster.arn,
        taskDefinition: task.arn,
        desiredCount: options.environment === "prod" ? 2 : 1,
        launchType: "FARGATE",
        networkConfiguration: {
            subnets: options.network.subnetIds.apply(ids => [ids[0]]),
            securityGroups: options.network.appSecurityGroupId!.apply(id => [id]),
            assignPublicIp: true,
        },
    }, { parent: options.parent });
    return { applicationId: service.id, applicationEndpoint: service.name };
}

export function createObservability(options: ObservabilityOptions): ObservabilityOutputs {
    const group = new aws.cloudwatch.LogGroup(`${options.name}-platform-logs`, {
        retentionInDays: options.environment === "prod" ? 365 : 30,
    }, { parent: options.parent });
    return { observabilityId: group.arn };
}